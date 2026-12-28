import {
  CfnOutput,
  CfnResource,
  Duration,
  RemovalPolicy,
  Stack,
  Validations,
  type StackProps,
} from 'aws-cdk-lib';
import type * as acm from 'aws-cdk-lib/aws-certificatemanager';
import * as cloudwatch from 'aws-cdk-lib/aws-cloudwatch';
import * as cloudwatchActions from 'aws-cdk-lib/aws-cloudwatch-actions';
import * as cognito from 'aws-cdk-lib/aws-cognito';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as logs from 'aws-cdk-lib/aws-logs';
import * as route53 from 'aws-cdk-lib/aws-route53';
import * as targets from 'aws-cdk-lib/aws-route53-targets';
import * as scheduler from 'aws-cdk-lib/aws-scheduler';
import * as schedulerTargets from 'aws-cdk-lib/aws-scheduler-targets';
import * as sns from 'aws-cdk-lib/aws-sns';
import * as snsSubscriptions from 'aws-cdk-lib/aws-sns-subscriptions';
import * as wafv2 from 'aws-cdk-lib/aws-wafv2';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import type { Construct } from 'constructs';
import { hostedZone } from './certificates-stack';
import {
  ALARM_NEW_DCR_CLIENTS_THRESHOLD,
  CLAUDE_CALLBACK_URL,
  CLAUDE_CODE_CIMD_URL,
  CLAUDE_CONNECTOR_CIMD_URL,
  CODEX_CIMD_URL,
  EXTRA_REDIRECT_URIS_DEFAULT,
  LOOPBACK_CALLBACK_URLS,
  SCOPE_DESCRIPTIONS,
  SCOPE_NAMES,
  TRIGGER_MEMORY_MB,
  TRIGGER_RESERVED_CONCURRENCY,
  TRIGGER_TIMEOUT_SECONDS,
  WAF_EVALUATION_WINDOW_SEC,
  WAF_REGISTRATION_PATH,
  WAF_REGISTRATION_RATE_LIMIT,
  type AppConfig,
} from './config';
import { LAMBDA_DIR } from './gateway-stack';

/** The MCP resource a client holds scopes of; a client holds scopes of exactly one resource. */
export type ClientResource = 'gateway' | 'runtime';

export interface AppClientSpec {
  /** Construct ID part, e.g. `GatewayClaude`. Unchanged from the previous version (R15). */
  readonly id: string;
  /** Client name in Cognito (without the sample prefix, D3), e.g. `pre-gateway-claude`. */
  readonly name: string;
  readonly resource: ClientResource;
  /** Confidential clients hold a secret (Claude stores it); public clients run locally. */
  readonly kind: 'public' | 'confidential';
  /** Exact redirect URL(s); Cognito compares host and path exactly, any port on loopback hosts. */
  readonly callbackUrls: readonly string[];
}

/**
 * Pre-registered app clients (D3, D24). Construct IDs are UNCHANGED from the previous version
 * so CloudFormation updates the clients in place and their client IDs stay the same (R15, F5).
 * Names drop the sample prefix; the pool name already carries it.
 */
export const APP_CLIENTS: readonly AppClientSpec[] = [
  {
    id: 'GatewayClaude',
    name: 'pre-gateway-claude',
    resource: 'gateway',
    kind: 'confidential',
    callbackUrls: [CLAUDE_CALLBACK_URL],
  },
  {
    id: 'GatewayLocal',
    name: 'pre-gateway-local',
    resource: 'gateway',
    kind: 'public',
    callbackUrls: [...LOOPBACK_CALLBACK_URLS],
  },
  {
    id: 'RuntimeClaude',
    name: 'pre-runtime-claude',
    resource: 'runtime',
    kind: 'confidential',
    callbackUrls: [CLAUDE_CALLBACK_URL],
  },
  {
    id: 'RuntimeLocal',
    name: 'pre-runtime-local',
    resource: 'runtime',
    kind: 'public',
    callbackUrls: [...LOOPBACK_CALLBACK_URLS],
  },
];

/** Validity of access and ID tokens. */
export const TOKEN_MINUTES = 60;
/** Validity of refresh tokens. */
export const REFRESH_TOKEN_DAYS = 30;
/**
 * Grace period of a rotated refresh token: a retry within it may still use the old one
 * (Cognito allows 0 to 60 seconds).
 */
export const REFRESH_TOKEN_ROTATION_GRACE = Duration.seconds(10);
/** Validity of the temporary password that `admin-create-user` e-mails to a new user. */
export const TEMP_PASSWORD_DAYS = 7;
export const MIN_PASSWORD_LENGTH = 12;

// Users are created by the operator with admin-create-user (no self sign-up). Cognito e-mails the
// invitation with the temporary password, so the template must contain {username} and {####}.
export const INVITATION_EMAIL_SUBJECT = 'Your account for the MCP sample';
export const INVITATION_EMAIL_BODY = [
  '<p>An account was created for you.</p>',
  '<p>Temporary password: <b>{####}</b></p>',
  '<p>Sign in with this e-mail address and the temporary password, then choose a new ',
  `password. The temporary password is valid for ${TEMP_PASSWORD_DAYS} days.</p>`,
  '<p>User ID: {username}</p>',
].join('');

export interface IdentityStackProps extends StackProps {
  readonly config: AppConfig;
  /** us-east-1 certificate with the custom login host; used only for a custom login domain. */
  readonly certificate: acm.ICertificate;
}

/**
 * URL of the CIMD document that Codex uses for one MCP server. When the authorization server
 * doesn't advertise `iss` in authorization responses, Codex identifies itself per MCP server with
 * `https://chatgpt.com/oauth/codex/<callback id>/client.json`, whose redirect URIs end in
 * `/callback/<callback id>`; the callback ID is the base64url form of the first 9 bytes of the
 * SHA-256 hash of the MCP server URL. The base document lists only `/callback`.
 */
export function codexServerCimdUrl(mcpServerUrl: string): string {
  const callbackId = createHash('sha256')
    .update(mcpServerUrl)
    .digest()
    .subarray(0, 9)
    .toString('base64url');
  return `https://chatgpt.com/oauth/codex/${callbackId}/client.json`;
}

/** Cognito accepts at most five URL patterns per CIMD policy. */
export const CIMD_POLICY_MAX_URLS = 5;

/**
 * Exact metadata URLs of the CIMD policy (D6, D27): Codex's base document, Claude Code's document
 * and Codex's per-server documents for both MCP servers. The consent gate accepts the same list.
 */
export function cimdPolicyUrls(config: AppConfig): string[] {
  const urls = [
    CODEX_CIMD_URL,
    CLAUDE_CODE_CIMD_URL,
    codexServerCimdUrl(config.gatewayResourceUrl),
    codexServerCimdUrl(config.runtimeResourceUrl),
    ...(config.cimdClaudeConnector ? [CLAUDE_CONNECTOR_CIMD_URL] : []),
  ];
  if (urls.length > CIMD_POLICY_MAX_URLS) {
    throw new Error(
      `A CIMD policy accepts at most ${CIMD_POLICY_MAX_URLS} URL patterns, got ${urls.length}.`,
    );
  }
  return urls;
}

/**
 * Cognito user pool for both MCP resources:
 *
 * - one resource server per MCP resource, with the public resource URL as identifier, because MCP
 *   clients send that URL as `resource` and Cognito binds the token audience to it;
 * - four pre-registered app clients (two confidential for the Claude connector, two public for
 *   local clients), one CIMD base client, and open DCR with the DCR guard;
 * - managed login version 2 on a custom domain or a Cognito domain prefix.
 *
 * The pool is a sample: no deletion protection, and it is destroyed with the stack.
 */
export class IdentityStack extends Stack {
  public readonly userPool: cognito.UserPool;
  /** Consent records of the consent gate; only with `consentGate`. */
  public readonly consentTable: dynamodb.Table | undefined;
  constructor(scope: Construct, id: string, props: IdentityStackProps) {
    super(scope, id, {
      description: 'MCP inbound auth sample: Cognito user pool, resource servers and app clients',
      ...props,
    });
    const { config, certificate } = props;

    const userPool = new cognito.UserPool(this, 'UserPool', {
      userPoolName: `${config.prefix}-users`,
      selfSignUpEnabled: false,
      signInAliases: { email: true },
      // Fixed at creation. Mobile keyboards often capitalize the first letter of an e-mail.
      signInCaseSensitive: false,
      autoVerify: { email: true },
      standardAttributes: { email: { required: true, mutable: true } },
      passwordPolicy: {
        minLength: MIN_PASSWORD_LENGTH,
        requireLowercase: false,
        requireUppercase: false,
        requireDigits: false,
        requireSymbols: false,
        tempPasswordValidity: Duration.days(TEMP_PASSWORD_DAYS),
      },
      mfa: cognito.Mfa.OPTIONAL,
      mfaSecondFactor: { otp: true, sms: false },
      enableSmsRole: false,
      accountRecovery: cognito.AccountRecovery.EMAIL_ONLY,
      email: cognito.UserPoolEmail.withCognito(),
      userInvitation: {
        emailSubject: INVITATION_EMAIL_SUBJECT,
        emailBody: INVITATION_EMAIL_BODY,
      },
      featurePlan: cognito.FeaturePlan.ESSENTIALS,
      deletionProtection: false,
      removalPolicy: RemovalPolicy.DESTROY,
    });
    this.userPool = userPool;

    // The identifier must equal the MCP URL exactly; scopes appear as `<identifier>/rentals.read`
    // and `<identifier>/rentals.write`. The descriptions are the consent texts.
    const scopes: Record<ClientResource, cognito.OAuthScope[]> = {
      gateway: this.resourceServerScopes(
        userPool,
        'GatewayResourceServer',
        config.gatewayResourceUrl,
        `${config.prefix}-gateway`,
      ),
      runtime: this.resourceServerScopes(
        userPool,
        'RuntimeResourceServer',
        config.runtimeResourceUrl,
        `${config.prefix}-runtime`,
      ),
    };

    // --- Pre-registered clients (3.1) ---
    for (const spec of APP_CLIENTS) {
      const isPublic = spec.kind === 'public';
      const client = new cognito.UserPoolClient(this, `${spec.id}Client`, {
        userPool,
        userPoolClientName: spec.name,
        generateSecret: !isPublic,
        // Rotation replaces ALLOW_REFRESH_TOKEN_AUTH (Cognito rejects both together), so CDK
        // leaves it out when the grace period is set.
        authFlows: { userSrp: true },
        refreshTokenRotationGracePeriod: isPublic ? REFRESH_TOKEN_ROTATION_GRACE : undefined,
        oAuth: {
          flows: { authorizationCodeGrant: true },
          scopes: [
            cognito.OAuthScope.OPENID,
            cognito.OAuthScope.EMAIL,
            cognito.OAuthScope.PROFILE,
            ...scopes[spec.resource],
          ],
          callbackUrls: [...spec.callbackUrls],
        },
        supportedIdentityProviders: [cognito.UserPoolClientIdentityProvider.COGNITO],
        preventUserExistenceErrors: true,
        enableTokenRevocation: true,
        accessTokenValidity: Duration.minutes(TOKEN_MINUTES),
        idTokenValidity: Duration.minutes(TOKEN_MINUTES),
        refreshTokenValidity: Duration.days(REFRESH_TOKEN_DAYS),
      });
      // Managed login version 2 renders no page for a client without a branding style.
      new cognito.CfnManagedLoginBranding(this, `${spec.id}Branding`, {
        userPoolId: userPool.userPoolId,
        clientId: client.userPoolClientId,
        useCognitoProvidedValues: true,
      });
      new CfnOutput(this, `Pre${spec.id}ClientId`, {
        value: client.userPoolClientId,
        description: `App client ${spec.name} (${spec.kind}, ${spec.resource})`,
      });
    }

    // --- CIMD base client (3.2) ---
    // cimd-base provides the grant types, scopes and token settings for CIMD clients (D4).
    // Callback URL: https://<domainName>/oauth/unused — a path on our host with no handler (D5).
    const cimdBase = new cognito.UserPoolClient(this, 'CimdBaseClient', {
      userPool,
      userPoolClientName: 'cimd-base',
      generateSecret: false,
      authFlows: { userSrp: true },
      refreshTokenRotationGracePeriod: REFRESH_TOKEN_ROTATION_GRACE,
      oAuth: {
        flows: { authorizationCodeGrant: true },
        scopes: [
          cognito.OAuthScope.OPENID,
          cognito.OAuthScope.EMAIL,
          cognito.OAuthScope.PROFILE,
          ...scopes.gateway,
          ...scopes.runtime,
        ],
        callbackUrls: [`https://${config.domainName}/oauth/unused`],
      },
      supportedIdentityProviders: [cognito.UserPoolClientIdentityProvider.COGNITO],
      preventUserExistenceErrors: true,
      enableTokenRevocation: true,
      accessTokenValidity: Duration.minutes(TOKEN_MINUTES),
      idTokenValidity: Duration.minutes(TOKEN_MINUTES),
      refreshTokenValidity: Duration.days(REFRESH_TOKEN_DAYS),
    });
    new cognito.CfnManagedLoginBranding(this, 'CimdBaseBranding', {
      userPoolId: userPool.userPoolId,
      clientId: cimdBase.userPoolClientId,
      useCognitoProvidedValues: true,
    });
    new CfnOutput(this, 'CimdBaseClientId', {
      value: cimdBase.userPoolClientId,
      description: 'CIMD base app client (public, the scopes of both MCP servers)',
    });

    // --- DCR configuration (3.3) ---
    // Set via addPropertyOverride because aws-cdk-lib 2.275.0 has no L1 for DcrConfiguration (D12).
    // R1: AllowedScopes names scopes of resource servers that CloudFormation creates after the user
    // pool. CreateUserPool accepts them: a fresh deployment with open DCR passed on 2026-11-30 (T12),
    // so no custom resource that sets DcrConfiguration later is needed.
    const cfnUserPool = userPool.node.defaultChild as cognito.CfnUserPool;
    cfnUserPool.addPropertyOverride('DcrConfiguration', {
      EnableStatus: config.openDcr ? 'Enabled' : 'Disabled',
      OpenDcrEnabled: config.openDcr ? true : undefined,
      // Cognito's enum for DCR grant types is implicit, client_credentials, code, jwt_bearer;
      // 'authorization_code' fails the deployment.
      OpenDcrGrantTypes: config.openDcr ? ['code'] : undefined,
      AuthenticatedGrantTypes: [],
      AllowedScopes: [config.gatewayResourceUrl, config.runtimeResourceUrl].flatMap((resource) =>
        SCOPE_NAMES.map((name) => `${resource}/${name}`),
      ),
    });
    // DcrConfiguration is in the registry schema but not in the bundled schema of aws-cdk-lib
    // 2.275.0 (D12). Acknowledge the validation warning that the property is unexpected.
    Validations.of(cfnUserPool).acknowledge({
      id: 'CloudFormation-Validate::F3002',
      reason: 'DcrConfiguration is in the AWS::Cognito::UserPool registry schema.',
    });

    if (config.openDcr) {
      new CfnOutput(this, 'RegistrationEndpoint', {
        value: `${config.loginBaseUrl}/oauth2/register`,
        description: 'DCR registration endpoint',
      });
    }

    // --- CIMD policy (3.4) ---
    // Maps the exact metadata URLs of Codex and Claude Code to cimd-base (D6, D27).
    // Claude connector URL is not listed; it uses a pre-registered confidential client (D27).
    const cimdPolicy = new CfnResource(this, 'CimdPolicy', {
      type: 'AWS::Cognito::CIMDPolicy',
      properties: {
        PolicyName: 'cimd-mcp-clients',
        UserPoolId: userPool.userPoolId,
        ClientId: cimdBase.userPoolClientId,
        URLPatterns: cimdPolicyUrls(config),
        // Minimum CacheDuration (1 day). Cognito uses it only when the document's Cache-Control
        // header sets no max-age between one day and one year; otherwise the header value wins.
        CacheDuration: 86400,
      },
    });
    // AWS::Cognito::CIMDPolicy is in the registry schema but not in the bundled aws-cdk-lib
    // schema (D12). Acknowledge the unknown-resource-type warning.
    Validations.of(cimdPolicy).acknowledge({
      id: 'CloudFormation-Validate::F3006',
      reason: 'AWS::Cognito::CIMDPolicy is in the CloudFormation registry.',
    });

    // --- WAF web ACL (3.5) — only while openDcr is on ---
    // Rate-based rule scoped to the registration path (D8). Logging off, default allow.
    if (config.openDcr) {
      const webAcl = new wafv2.CfnWebACL(this, 'DcrWebAcl', {
        name: `${config.prefix}-dcr`,
        scope: 'REGIONAL',
        defaultAction: { allow: {} },
        visibilityConfig: {
          cloudWatchMetricsEnabled: true,
          metricName: `${config.prefix}-dcr`,
          sampledRequestsEnabled: true,
        },
        rules: [
          {
            name: 'DcrRateLimit',
            priority: 1,
            action: { block: {} },
            statement: {
              rateBasedStatement: {
                limit: WAF_REGISTRATION_RATE_LIMIT,
                evaluationWindowSec: WAF_EVALUATION_WINDOW_SEC,
                aggregateKeyType: 'IP',
                scopeDownStatement: {
                  byteMatchStatement: {
                    searchString: WAF_REGISTRATION_PATH,
                    fieldToMatch: { uriPath: {} },
                    textTransformations: [{ priority: 0, type: 'NONE' }],
                    positionalConstraint: 'STARTS_WITH',
                  },
                },
              },
            },
            visibilityConfig: {
              cloudWatchMetricsEnabled: true,
              metricName: 'DcrRateLimit',
              sampledRequestsEnabled: true,
            },
          },
        ],
      });

      new wafv2.CfnWebACLAssociation(this, 'DcrWebAclAssociation', {
        resourceArn: userPool.userPoolArn,
        webAclArn: webAcl.attrArn,
      });

      new CfnOutput(this, 'WebAclArn', {
        value: webAcl.attrArn,
        description: 'WAF web ACL ARN for the Cognito user pool (rate limit on /oauth2/register)',
      });
    }

    // --- DCR guard (3.6 / 3.7) — always deployed, independent of openDcr ---
    // The guard stays when openDcr is turned off because Cognito keeps registered clients (D25).

    const guardAsset = lambda.Code.fromAsset(join(LAMBDA_DIR, 'dcr-guard'));
    const metricNamespace = `${config.prefix}/DcrGuard`;

    const makeGuardFunction = (
      id: string,
      handlerName: string,
      description: string,
      environment: Record<string, string>,
      overrides?: {
        timeoutSeconds?: number;
        reservedConcurrentExecutions?: number;
        memorySize?: number;
      },
    ) =>
      new lambda.Function(this, id, {
        runtime: lambda.Runtime.NODEJS_22_X,
        architecture: lambda.Architecture.ARM_64,
        handler: handlerName,
        code: guardAsset,
        timeout: Duration.seconds(overrides?.timeoutSeconds ?? 15),
        reservedConcurrentExecutions: overrides?.reservedConcurrentExecutions,
        memorySize: overrides?.memorySize ?? 128,
        environment,
        description,
        logGroup: new logs.LogGroup(this, `${id}Logs`, {
          retention: logs.RetentionDays.ONE_WEEK,
          removalPolicy: RemovalPolicy.DESTROY,
        }),
      });

    // Consent gate: the trigger reads the records that the gate (Edge stack) writes. The table
    // lives here because the trigger's stack must not depend on the Edge stack.
    const consentTable = config.consentGate
      ? new dynamodb.Table(this, 'ConsentTable', {
          partitionKey: { name: 'pk', type: dynamodb.AttributeType.STRING },
          sortKey: { name: 'sk', type: dynamodb.AttributeType.STRING },
          billingMode: dynamodb.BillingMode.PAY_PER_REQUEST,
          timeToLiveAttribute: 'expiresAt',
          removalPolicy: RemovalPolicy.DESTROY,
        })
      : undefined;
    this.consentTable = consentTable;

    // 3.6: Pre-token-generation trigger (preventive)
    const triggerFn = makeGuardFunction(
      'DcrTrigger',
      'trigger.handler',
      'DCR guard: refuses tokens to dcr_ clients with redirect URIs outside the allowlist',
      {
        EXTRA_REDIRECT_URIS: JSON.stringify(EXTRA_REDIRECT_URIS_DEFAULT),
        TRUSTED_REDIRECT_HOSTS: JSON.stringify(config.trustedRedirectHosts),
        METRIC_NAMESPACE: metricNamespace,
        ...(consentTable
          ? {
              CONSENT_MODE: 'enforce',
              CONSENT_TABLE: consentTable.tableName,
              CONSENT_MESSAGE: `Consent required: sign in again from your MCP client through ${config.origin}`,
            }
          : {}),
      },
      {
        timeoutSeconds: TRIGGER_TIMEOUT_SECONDS,
        reservedConcurrentExecutions: TRIGGER_RESERVED_CONCURRENCY,
        memorySize: TRIGGER_MEMORY_MB,
      },
    );

    // Wire the trigger. CDK adds the dependency UserPool → TriggerFn.
    // Event version V2_0 (Essentials or Plus) adds request.scopes, which the consent check needs;
    // the guard reads only callerContext.clientId and userPoolId, which every version carries.
    userPool.addTrigger(
      cognito.UserPoolOperation.PRE_TOKEN_GENERATION_CONFIG,
      triggerFn,
      cognito.LambdaVersion.V2_0,
    );

    // Separately attached IAM policy (R18): the trigger's role gets DescribeUserPoolClient AFTER
    // the pool is created. The function does NOT depend on this policy, breaking the CDK cycle
    // pool → trigger → role → (policy) → pool.
    const triggerPolicy = new iam.Policy(this, 'DcrTriggerPolicy', {
      document: new iam.PolicyDocument({
        statements: [
          new iam.PolicyStatement({
            actions: ['cognito-idp:DescribeUserPoolClient'],
            resources: [userPool.userPoolArn],
          }),
          ...(consentTable
            ? [
                new iam.PolicyStatement({
                  actions: ['dynamodb:Query'],
                  resources: [consentTable.tableArn],
                }),
              ]
            : []),
        ],
      }),
    });
    triggerPolicy.attachToRole(triggerFn.role!);
    if (consentTable) {
      new CfnOutput(this, 'ConsentTableName', {
        value: consentTable.tableName,
        description: 'Consent records of the consent gate (pk = sub, sk = "<clientId> <scope>")',
      });
    }

    // 3.7: Reaper (hygiene) + EventBridge Scheduler schedule every minute
    const reaperFn = makeGuardFunction(
      'DcrReaper',
      'reaper.handler',
      'DCR guard: deletes dcr_ clients with redirect URIs outside the allowlist and emits metrics',
      {
        USER_POOL_ID: userPool.userPoolId,
        METRIC_NAMESPACE: metricNamespace,
        EXTRA_REDIRECT_URIS: JSON.stringify(EXTRA_REDIRECT_URIS_DEFAULT),
        TRUSTED_REDIRECT_HOSTS: JSON.stringify(config.trustedRedirectHosts),
      },
    );

    new scheduler.Schedule(this, 'DcrReaperSchedule', {
      scheduleName: `${config.prefix}-dcr-reaper`,
      description: 'DCR guard: run the reaper every minute',
      schedule: scheduler.ScheduleExpression.rate(Duration.minutes(1)),
      target: new schedulerTargets.LambdaInvoke(reaperFn),
    });

    // Reaper IAM: ListUserPoolClients, DescribeUserPoolClient, DeleteUserPoolClient on the pool.
    // Separately attached so the same break-cycle pattern holds as for the trigger.
    const reaperPolicy = new iam.Policy(this, 'DcrReaperPolicy', {
      document: new iam.PolicyDocument({
        statements: [
          new iam.PolicyStatement({
            actions: [
              'cognito-idp:ListUserPoolClients',
              'cognito-idp:DescribeUserPoolClient',
              'cognito-idp:DeleteUserPoolClient',
            ],
            resources: [userPool.userPoolArn],
          }),
        ],
      }),
    });
    reaperPolicy.attachToRole(reaperFn.role!);

    // 3.7: Alarms and SNS topic
    const guardTopic = new sns.Topic(this, 'GuardTopic', {
      displayName: `${config.prefix} DCR Guard Alarms`,
    });

    if (config.alarmEmail) {
      guardTopic.addSubscription(new snsSubscriptions.EmailSubscription(config.alarmEmail));
    }

    const topicAction = new cloudwatchActions.SnsAction(guardTopic);

    const makeAlarm = (
      id: string,
      metric: cloudwatch.IMetric,
      threshold: number,
      comparisonOperator: cloudwatch.ComparisonOperator,
      evaluationPeriods: number,
      treatMissingData: cloudwatch.TreatMissingData,
    ) => {
      const alarm = new cloudwatch.Alarm(this, id, {
        metric,
        threshold,
        comparisonOperator,
        evaluationPeriods,
        treatMissingData,
      });
      alarm.addAlarmAction(topicAction);
      return alarm;
    };

    // Alarm 1: unusual registration volume — NewDcrClients Sum over 1 hour > 50
    makeAlarm(
      'NewDcrClientsAlarm',
      new cloudwatch.Metric({
        namespace: metricNamespace,
        metricName: 'NewDcrClients',
        statistic: 'Sum',
        period: Duration.hours(1),
      }),
      ALARM_NEW_DCR_CLIENTS_THRESHOLD,
      cloudwatch.ComparisonOperator.GREATER_THAN_THRESHOLD,
      1,
      cloudwatch.TreatMissingData.NOT_BREACHING,
    );

    // Alarm 2: failures of the trigger > 0 over 5 minutes. A refusal is a thrown error and so
    // counts in Lambda Errors; the trigger reports refusals as RefusedTokens, and the alarm
    // subtracts them. What remains: timeouts, crashes, failed describe calls and throttles.
    const refusedTokens = new cloudwatch.Metric({
      namespace: metricNamespace,
      metricName: 'RefusedTokens',
      statistic: 'Sum',
      period: Duration.minutes(5),
    });
    makeAlarm(
      'TriggerErrorsAlarm',
      new cloudwatch.MathExpression({
        expression: 'errors - FILL(refused, 0) + throttles',
        usingMetrics: {
          errors: triggerFn.metricErrors({ period: Duration.minutes(5) }),
          refused: refusedTokens,
          throttles: triggerFn.metricThrottles({ period: Duration.minutes(5) }),
        },
        period: Duration.minutes(5),
      }),
      0,
      cloudwatch.ComparisonOperator.GREATER_THAN_THRESHOLD,
      1,
      cloudwatch.TreatMissingData.NOT_BREACHING,
    );

    // Alarm 2b: refused tokens > 0 over 5 minutes. Each refusal is a token request of a dcr_
    // client with a callback URL outside the allowlist: an attack attempt, or a client that the
    // reaper hasn't deleted yet.
    makeAlarm(
      'TokensRefusedAlarm',
      refusedTokens,
      0,
      cloudwatch.ComparisonOperator.GREATER_THAN_THRESHOLD,
      1,
      cloudwatch.TreatMissingData.NOT_BREACHING,
    );

    // Alarm 3: reaper errors > 0 over 5 minutes
    makeAlarm(
      'ReaperErrorsAlarm',
      reaperFn.metricErrors({ period: Duration.minutes(5) }),
      0,
      cloudwatch.ComparisonOperator.GREATER_THAN_THRESHOLD,
      1,
      cloudwatch.TreatMissingData.NOT_BREACHING,
    );

    // Alarm 4: reaper DcrClients SampleCount < 1 over 10 minutes — reaper stopped reporting
    makeAlarm(
      'ReaperHealthAlarm',
      new cloudwatch.Metric({
        namespace: metricNamespace,
        metricName: 'DcrClients',
        statistic: 'SampleCount',
        period: Duration.minutes(10),
      }),
      1,
      cloudwatch.ComparisonOperator.LESS_THAN_THRESHOLD,
      1,
      cloudwatch.TreatMissingData.BREACHING,
    );

    new CfnOutput(this, 'GuardTopicArn', {
      value: guardTopic.topicArn,
      description: 'SNS topic for DCR guard alarms',
    });

    // --- Managed login domain ---
    if (config.login.kind === 'custom') {
      const domain = userPool.addDomain('ManagedLoginDomain', {
        customDomain: { domainName: config.login.domainName, certificate },
        managedLoginVersion: cognito.ManagedLoginVersion.NEWER_MANAGED_LOGIN,
      });
      new route53.ARecord(this, 'ManagedLoginAlias', {
        zone: hostedZone(this, 'Zone', config),
        recordName: config.login.domainName,
        target: route53.RecordTarget.fromAlias(new targets.UserPoolDomainTarget(domain)),
      });
    } else {
      userPool.addDomain('ManagedLoginDomain', {
        cognitoDomain: { domainPrefix: config.login.prefix },
        managedLoginVersion: cognito.ManagedLoginVersion.NEWER_MANAGED_LOGIN,
      });
    }

    // --- Standard outputs ---
    new CfnOutput(this, 'UserPoolId', { value: userPool.userPoolId });
    new CfnOutput(this, 'LoginBaseUrl', { value: config.loginBaseUrl });
  }

  /** A resource server with the read and the write scope; returns both as OAuth scopes. */
  private resourceServerScopes(
    userPool: cognito.UserPool,
    id: string,
    identifier: string,
    name: string,
  ): cognito.OAuthScope[] {
    const serverScopes = SCOPE_NAMES.map(
      (scopeName) =>
        new cognito.ResourceServerScope({
          scopeName,
          scopeDescription: SCOPE_DESCRIPTIONS[scopeName],
        }),
    );
    const server = userPool.addResourceServer(id, {
      identifier,
      userPoolResourceServerName: name,
      scopes: serverScopes,
    });
    return serverScopes.map((scope) => cognito.OAuthScope.resourceServer(server, scope));
  }
}
