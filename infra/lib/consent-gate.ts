import { CfnOutput, Duration, Fn, RemovalPolicy, Stack } from 'aws-cdk-lib';
import * as apigwv2 from 'aws-cdk-lib/aws-apigatewayv2';
import { HttpLambdaIntegration } from 'aws-cdk-lib/aws-apigatewayv2-integrations';
import * as cloudfront from 'aws-cdk-lib/aws-cloudfront';
import * as origins from 'aws-cdk-lib/aws-cloudfront-origins';
import * as cognito from 'aws-cdk-lib/aws-cognito';
import type * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as logs from 'aws-cdk-lib/aws-logs';
import * as secretsmanager from 'aws-cdk-lib/aws-secretsmanager';
import { Construct } from 'constructs';
import { join } from 'node:path';
import type { AppConfig } from './config';
import { EXTRA_REDIRECT_URIS_DEFAULT } from './config';
import { LAMBDA_DIR, cognitoIssuer } from './gateway-stack';
import { cimdPolicyUrls } from './identity-stack';

/** CloudFront path pattern of the gate; its three paths are below. */
export const CONSENT_GATE_PATH_PATTERN = '/consent/*';
/** The facade's `authorization_endpoint` when the gate is deployed. */
export const CONSENT_AUTHORIZE_PATH = '/consent/authorize';
/** Callback of the gate's own app client. */
export const CONSENT_CALLBACK_PATH = '/consent/callback';
/** Target of the consent page's Allow and Deny form. */
export const CONSENT_DECISION_PATH = '/consent/decision';
/** Origin custom header with which CloudFront proves to the function that a request came through it. */
export const CONSENT_ORIGIN_SECRET_HEADER = 'x-consent-gate-origin';
/** App client name; `pre-` because the sample registers it itself. */
export const CONSENT_GATE_CLIENT_NAME = 'pre-consent-gate';

export interface ConsentGateProps {
  readonly config: AppConfig;
  readonly userPool: cognito.IUserPool;
  /** User pool ID as a string, for the issuer and the IAM resource ARN. */
  readonly userPoolId: string;
  /** Consent table of the Identity stack; the trigger reads what the gate writes. */
  readonly consentTable: dynamodb.ITable;
}

/**
 * Consent gate (context key `consentGate`): a confidential app client that signs the user in, a
 * Lambda function behind CloudFront under `/consent/*` that shows the consent page and stores the
 * user's decision, and the CloudFront behavior for it. See infra/lambda/consent-gate/index.mjs.
 *
 * CloudFront reaches the function through an API Gateway HTTP API. A Lambda function URL doesn't
 * fit: with origin access control, every form POST would need the payload hash from the browser,
 * and without IAM auth the URL needs a public resource policy, which account guardrails often
 * remove (observed in the test account). API Gateway invokes the function with a non-public
 * permission. CloudFront adds a secret header that the function checks before anything else.
 */
export class ConsentGate extends Construct {
  /** Behavior to register under `CONSENT_GATE_PATH_PATTERN`. */
  public readonly behavior: cloudfront.BehaviorOptions;
  /** `https://<domainName>/consent/authorize`. */
  public readonly authorizationEndpoint: string;

  constructor(scope: Construct, id: string, props: ConsentGateProps) {
    super(scope, id);
    const { config, userPool, userPoolId, consentTable } = props;
    this.authorizationEndpoint = `${config.origin}${CONSENT_AUTHORIZE_PATH}`;

    // The gate only needs to know who the user is: openid and email, no resource scopes.
    const client = new cognito.UserPoolClient(this, 'Client', {
      userPool,
      userPoolClientName: CONSENT_GATE_CLIENT_NAME,
      generateSecret: true,
      oAuth: {
        flows: { authorizationCodeGrant: true },
        scopes: [cognito.OAuthScope.OPENID, cognito.OAuthScope.EMAIL],
        callbackUrls: [`${config.origin}${CONSENT_CALLBACK_PATH}`],
      },
      supportedIdentityProviders: [cognito.UserPoolClientIdentityProvider.COGNITO],
      preventUserExistenceErrors: true,
      enableTokenRevocation: true,
      accessTokenValidity: Duration.minutes(5),
      idTokenValidity: Duration.minutes(5),
      refreshTokenValidity: Duration.minutes(60),
    });
    // Managed login version 2 renders no page for a client without a branding style.
    new cognito.CfnManagedLoginBranding(this, 'Branding', {
      userPoolId,
      clientId: client.userPoolClientId,
      useCognitoProvidedValues: true,
    });

    const originSecret = new secretsmanager.Secret(this, 'OriginSecret', {
      description:
        'Consent gate: origin secret header value that CloudFront adds when calling the HTTP API',
      generateSecretString: { excludePunctuation: true, passwordLength: 40 },
      removalPolicy: RemovalPolicy.DESTROY,
    });

    const fn = new lambda.Function(this, 'Function', {
      runtime: lambda.Runtime.NODEJS_22_X,
      architecture: lambda.Architecture.ARM_64,
      handler: 'index.handler',
      code: lambda.Code.fromAsset(join(LAMBDA_DIR, 'consent-gate')),
      // CPU scales with memory; SDK calls need more than 128 MB (T16).
      memorySize: 1024,
      timeout: Duration.seconds(10),
      description: 'Consent gate: consent page in front of managed login for CIMD and DCR clients',
      environment: {
        LOGIN_BASE_URL: config.loginBaseUrl,
        ORIGIN: config.origin,
        CLIENT_ID: client.userPoolClientId,
        USER_POOL_ID: userPoolId,
        ISSUER: cognitoIssuer(config.region, userPoolId),
        CONSENT_TABLE: consentTable.tableName,
        CIMD_URLS: JSON.stringify(cimdPolicyUrls(config)),
        ...(config.consentTtlDays === undefined
          ? {}
          : { CONSENT_TTL_DAYS: String(config.consentTtlDays) }),
        TRUSTED_REDIRECT_HOSTS: JSON.stringify(config.trustedRedirectHosts),
        EXTRA_REDIRECT_URIS: JSON.stringify(EXTRA_REDIRECT_URIS_DEFAULT),
        ORIGIN_SECRET_ARN: originSecret.secretArn,
      },
      logGroup: new logs.LogGroup(this, 'Logs', {
        retention: logs.RetentionDays.ONE_WEEK,
        removalPolicy: RemovalPolicy.DESTROY,
      }),
    });
    // The gate reads its own client secret and dcr_ clients at run time; its secret is never in
    // its configuration.
    fn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ['cognito-idp:DescribeUserPoolClient'],
        resources: [
          Stack.of(this).formatArn({
            service: 'cognito-idp',
            resource: 'userpool',
            resourceName: userPoolId,
          }),
        ],
      }),
    );
    consentTable.grant(
      fn,
      'dynamodb:GetItem',
      'dynamodb:PutItem',
      'dynamodb:DeleteItem',
      'dynamodb:Query',
    );
    originSecret.grantRead(fn);

    // Every route goes to the function, which routes by method and path itself. Same event
    // format (payload 2.0) as a function URL.
    const api = new apigwv2.HttpApi(this, 'Api', {
      description: 'Consent gate: origin of /consent/* behind CloudFront',
      defaultIntegration: new HttpLambdaIntegration('Function', fn),
      createDefaultStage: false,
    });
    new apigwv2.HttpStage(this, 'Stage', {
      httpApi: api,
      stageName: '$default',
      autoDeploy: true,
      // A consent page sees a handful of requests per sign-in.
      throttle: { rateLimit: 20, burstLimit: 40 },
    });
    // https://<api-id>.execute-api.<region>.amazonaws.com -> host part.
    const apiHost = Fn.select(2, Fn.split('/', api.apiEndpoint));
    this.behavior = {
      origin: new origins.HttpOrigin(apiHost, {
        protocolPolicy: cloudfront.OriginProtocolPolicy.HTTPS_ONLY,
        originSslProtocols: [cloudfront.OriginSslPolicy.TLS_V1_2],
        // CloudFront overwrites a header of the same name that a viewer sends (F7).
        customHeaders: { [CONSENT_ORIGIN_SECRET_HEADER]: originSecret.secretValue.unsafeUnwrap() },
      }),
      viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
      allowedMethods: cloudfront.AllowedMethods.ALLOW_ALL,
      cachePolicy: cloudfront.CachePolicy.CACHING_DISABLED,
      // Query string, cookies and Origin must reach the function; the Host header must not.
      originRequestPolicy: cloudfront.OriginRequestPolicy.ALL_VIEWER_EXCEPT_HOST_HEADER,
    };

    new CfnOutput(Stack.of(this), 'ConsentGateClientId', {
      value: client.userPoolClientId,
      description: `App client ${CONSENT_GATE_CLIENT_NAME} (confidential, openid and email)`,
    });
    new CfnOutput(Stack.of(this), 'ConsentGateAuthorizeUrl', {
      value: this.authorizationEndpoint,
      description: 'Authorization endpoint in the facade metadata (consent gate)',
    });
  }
}
