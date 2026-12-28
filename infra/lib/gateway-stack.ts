import { join } from 'node:path';
import {
  CfnOutput,
  Duration,
  RemovalPolicy,
  Stack,
  Validations,
  type StackProps,
} from 'aws-cdk-lib';
import * as agentcore from 'aws-cdk-lib/aws-bedrockagentcore';
import type * as cognito from 'aws-cdk-lib/aws-cognito';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as nodejs from 'aws-cdk-lib/aws-lambda-nodejs';
import * as logs from 'aws-cdk-lib/aws-logs';
import type { Construct } from 'constructs';
import { type AppConfig } from './config';
import { resourceScopes } from './edge-functions';

/**
 * Directory of the Lambda handlers (plain ESM). Only the request interceptor has a dependency
 * (aws-jwt-verify) and is bundled with esbuild; the others deploy as they are.
 */
export const LAMBDA_DIR = join(import.meta.dirname, '..', 'lambda');
/** Repository root with the npm lock file that esbuild bundling resolves dependencies from. */
const REPO_ROOT = join(import.meta.dirname, '..', '..');
/** Lambda target with show_profile; MCP clients see `account___show_profile`. */
export const ACCOUNT_TARGET_NAME = 'account';
/** MCP server target on AgentCore Runtime; MCP clients see `rentals___<tool>`. */
export const RENTALS_TARGET_NAME = 'rentals';
/** SigV4 signing name for calls from the gateway to AgentCore Runtime. */
export const RUNTIME_SIGNING_SERVICE = 'bedrock-agentcore';
/**
 * MCP versions the gateway advertises: all versions AgentCore Gateway supports, so each client
 * negotiates its own. The service rejects an empty MCP configuration.
 */
export const MCP_VERSIONS = ['2026-07-28', '2025-11-25', '2025-06-18', '2025-03-26'] as const;

/** Issuer of the user pool's tokens. `userPoolId` may be a token (stack reference). */
export function cognitoIssuer(region: string, userPoolId: string): string {
  return `https://cognito-idp.${region}.amazonaws.com/${userPoolId}`;
}

/** OpenID Connect discovery document of the user pool, for the JWT authorizers. */
export function cognitoDiscoveryUrl(region: string, userPoolId: string): string {
  return `${cognitoIssuer(region, userPoolId)}/.well-known/openid-configuration`;
}

/**
 * Resource-based policy of the rentals runtime: the gateway role may invoke it, every other
 * principal is denied, even with an identity policy that allows the action.
 */
export function rentalsRuntimePolicy(
  gatewayRoleArn: string,
  runtimeArn: string,
): iam.PolicyDocument {
  const action = 'bedrock-agentcore:InvokeAgentRuntime';
  return new iam.PolicyDocument({
    statements: [
      new iam.PolicyStatement({
        sid: 'AllowGatewayRole',
        principals: [new iam.ArnPrincipal(gatewayRoleArn)],
        actions: [action],
        resources: [runtimeArn],
      }),
      new iam.PolicyStatement({
        sid: 'DenyOtherPrincipals',
        effect: iam.Effect.DENY,
        principals: [new iam.AnyPrincipal()],
        actions: [action],
        resources: [runtimeArn],
        conditions: { ArnNotEquals: { 'aws:PrincipalArn': gatewayRoleArn } },
      }),
    ],
  });
}

export interface GatewayStackProps extends StackProps {
  readonly config: AppConfig;
  readonly userPool: cognito.IUserPool;
  /** Runtime with IAM inbound authorization that serves the rental tools. */
  readonly rentalsRuntime: agentcore.IBedrockAgentRuntime;
  /** Invocation URL of `rentalsRuntime` (RuntimeStack.rentalsRuntimeUrl). */
  readonly rentalsRuntimeUrl: string;
}

/**
 * MCP server on AgentCore Gateway with Cognito inbound authorization:
 *
 * - the JWT authorizer accepts access tokens whose audience is the public gateway resource URL
 *   and that carry at least one of its scopes, `rentals.read` or `rentals.write`, without a
 *   client list. Each tool checks its own scope;
 * - a request interceptor verifies the token again and writes the caller into every tool call,
 *   whichever target serves it;
 * - the Lambda target `account` with show_profile;
 * - the MCP server target `rentals` on AgentCore Runtime with list_unicorns, rent_unicorn and
 *   return_unicorn. The gateway signs its calls with its own role (SigV4); the runtime accepts
 *   IAM only, and its resource-based policy denies every other principal, so the caller
 *   argument can't be forged by going around the gateway.
 */
export class GatewayStack extends Stack {
  /** MCP endpoint of the gateway, `https://<gateway-id>.gateway.bedrock-agentcore.<region>.amazonaws.com/mcp`. */
  public readonly gatewayUrl: string;

  constructor(scope: Construct, id: string, props: GatewayStackProps) {
    super(scope, id, {
      description: 'MCP inbound auth sample: AgentCore Gateway with Cognito JWT authorizer',
      ...props,
    });
    const { config, userPool, rentalsRuntime, rentalsRuntimeUrl } = props;
    const gatewayName = `${config.prefix}-gateway`;

    const functionProps = (
      name: string,
      description: string,
      environment: Record<string, string> = {},
    ) => ({
      runtime: lambda.Runtime.NODEJS_22_X,
      architecture: lambda.Architecture.ARM_64,
      timeout: Duration.seconds(5),
      memorySize: 128,
      environment,
      description,
      logGroup: new logs.LogGroup(this, `${name}Logs`, {
        retention: logs.RetentionDays.ONE_WEEK,
        removalPolicy: RemovalPolicy.DESTROY,
      }),
    });
    // RESOURCE_URL: show_profile checks the read scope of this resource (`<URL>/rentals.read`).
    const tools = new lambda.Function(this, 'Tools', {
      ...functionProps('Tools', 'MCP sample: show_profile behind the gateway', {
        RESOURCE_URL: config.gatewayResourceUrl,
      }),
      handler: 'index.handler',
      code: lambda.Code.fromAsset(join(LAMBDA_DIR, 'tools')),
    });
    const interceptor = new nodejs.NodejsFunction(this, 'Interceptor', {
      ...functionProps(
        'Interceptor',
        'MCP sample: request interceptor that adds the verified caller to tool calls',
        { USER_POOL_ID: userPool.userPoolId },
      ),
      entry: join(LAMBDA_DIR, 'interceptor', 'index.mjs'),
      projectRoot: REPO_ROOT,
      depsLockFilePath: join(REPO_ROOT, 'package-lock.json'),
      bundling: { format: nodejs.OutputFormat.ESM, target: 'node22' },
    });

    // Own role: the default role of the L2 construct also trusts the service without conditions.
    const role = new iam.Role(this, 'GatewayRole', {
      description: 'MCP sample: AgentCore Gateway service role',
      assumedBy: new iam.ServicePrincipal('bedrock-agentcore.amazonaws.com', {
        conditions: {
          StringEquals: { 'aws:SourceAccount': config.account },
          ArnLike: {
            'aws:SourceArn': `arn:aws:bedrock-agentcore:${config.region}:${config.account}:gateway/${gatewayName}-*`,
          },
        },
      }),
    });

    const gateway = new agentcore.Gateway(this, 'Gateway', {
      gatewayName,
      role,
      description: 'MCP sample: Cognito inbound authorization',
      protocolConfiguration: new agentcore.McpProtocolConfiguration({
        supportedVersions: MCP_VERSIONS.map((version) => agentcore.MCPProtocolVersion.of(version)),
        instructions:
          'Unicorn Rentals: rentals___list_unicorns shows your rentals, rentals___rent_unicorn ' +
          'and rentals___return_unicorn rent and return unicorns for the signed-in customer; ' +
          'account___show_profile shows the signed-in caller.',
      }),
      // The headers carry the bearer token; the interceptor logs header names only.
      interceptorConfigurations: [
        agentcore.LambdaInterceptor.forRequest(interceptor, { passRequestHeaders: true }),
      ],
      authorizerConfiguration: agentcore.GatewayAuthorizer.usingCustomJwt({
        discoveryUrl: cognitoDiscoveryUrl(config.region, userPool.userPoolId),
        // Resource binding puts the MCP resource URL into `aud`; the MCP spec requires this check.
        allowedAudience: [config.gatewayResourceUrl],
        // A token needs at least one of them; the tools check which one they need.
        allowedScopes: resourceScopes(config.gatewayResourceUrl),
      }),
    });
    // Logical ID ToolsTarget kept from the single-target layout, so the rename from `rentals`
    // to `account` is an in-place update (Name is not create-only).
    const accountTarget = gateway.addLambdaTarget('ToolsTarget', {
      gatewayTargetName: ACCOUNT_TARGET_NAME,
      description: 'Unicorn Rentals account: show the signed-in profile',
      lambdaFunction: tools,
      toolSchema: agentcore.ToolSchema.fromInline([
        {
          name: 'show_profile',
          description:
            "Shows the signed-in user's profile from the verified token. Changes nothing.",
          inputSchema: {
            type: agentcore.SchemaDefinitionType.OBJECT,
            properties: {
              user_id: {
                type: agentcore.SchemaDefinitionType.STRING,
                description:
                  'Ignored. The caller always comes from the verified token; the result shows ' +
                  'the value as ignored_argument_user_id.',
              },
            },
          },
        },
      ]),
    });

    // The gateway reads the tools, with their annotations, from the runtime when it creates or
    // updates the target (listing mode DEFAULT); after changing the server's tools, run
    // `aws bedrock-agentcore-control synchronize-gateway-targets`.
    rentalsRuntime.grantInvokeRuntime(role);
    // Only the gateway may invoke the runtime: without the explicit Deny, any principal whose
    // identity policy allows InvokeAgentRuntime, such as an administrator, could call the
    // runtime and pass any caller. AWS pattern "Restrict IAM (SigV4) inbound invocation to your
    // gateway"; it holds because the role's trust policy admits this account's gateway only.
    const runtimePolicy = new agentcore.CfnResourcePolicy(this, 'RentalsRuntimePolicy', {
      resourceArn: rentalsRuntime.agentRuntimeArn,
      policy: this.toJsonString(rentalsRuntimePolicy(role.roleArn, rentalsRuntime.agentRuntimeArn)),
    });
    const rentalsTarget = gateway.addMcpServerTarget('RentalsTarget', {
      gatewayTargetName: RENTALS_TARGET_NAME,
      description: 'Unicorn Rentals: list, rent and return unicorns (AgentCore Runtime)',
      endpoint: rentalsRuntimeUrl,
      credentialProviderConfigurations: [
        agentcore.GatewayCredentialProvider.fromIamRole({
          service: RUNTIME_SIGNING_SERVICE,
          region: config.region,
        }),
      ],
    });
    // Create the target only after the rename has freed the name `rentals`, after the role may
    // invoke the runtime (creating the target already lists the runtime's tools) and after the
    // runtime refuses everyone else.
    rentalsTarget.node.addDependency(accountTarget, role, runtimePolicy);

    // Advertise the public host in the gateway's own 401 challenge and protected resource
    // metadata instead of the AWS-assigned host. CloudFront sets the header
    // x-amzn-bedrock-agentcore-gateway-domain as an origin custom header on the gateway origin.
    // The L2 construct has no property for this setting as of aws-cdk-lib 2.275.0; CloudFormation
    // accepts it.
    const cfnGateway = gateway.node.defaultChild as agentcore.CfnGateway;
    cfnGateway.addPropertyOverride('DomainOverride', { DefaultDomain: config.domainName });
    // The schema bundled with aws-cdk-lib does not know the property yet; the registry does.
    Validations.of(cfnGateway).acknowledge({
      id: 'CloudFormation-Validate::F3002',
      reason: 'DomainOverride is in the AWS::BedrockAgentCore::Gateway registry schema.',
    });

    if (gateway.gatewayUrl === undefined) {
      throw new Error('AgentCore Gateway has no URL attribute.');
    }
    this.gatewayUrl = gateway.gatewayUrl;
    new CfnOutput(this, 'GatewayUrl', { value: gateway.gatewayUrl });
  }
}
