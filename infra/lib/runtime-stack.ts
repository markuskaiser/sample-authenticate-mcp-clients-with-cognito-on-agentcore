import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { CfnOutput, Duration, Fn, Lazy, RemovalPolicy, Stack, type StackProps } from 'aws-cdk-lib';
import * as agentcore from 'aws-cdk-lib/aws-bedrockagentcore';
import type * as cognito from 'aws-cdk-lib/aws-cognito';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import * as iam from 'aws-cdk-lib/aws-iam';
import type { Construct } from 'constructs';
import { type AppConfig } from './config';
import { resourceScopes } from './edge-functions';
import { cognitoDiscoveryUrl } from './gateway-stack';

/** Build output of `npm run build:mcp-server` (direct code deployment). */
export const RUNTIME_BUILD_DIR = join(import.meta.dirname, '..', '..', 'mcp-server', 'build');

/** Returns `path` if it contains the packaged server (`main.py` at the root), otherwise throws. */
export function assertRuntimeCode(path: string = RUNTIME_BUILD_DIR): string {
  if (!existsSync(join(path, 'main.py'))) {
    throw new Error(`${join(path, 'main.py')} is missing. Run \`npm run build:mcp-server\` first.`);
  }
  return path;
}

/** Runtime name: the prefix with underscores, because runtime names allow no hyphens. */
export function runtimeName(prefix: string): string {
  return `${prefix.replaceAll('-', '_')}_mcp`;
}

/** Name of the runtime behind AgentCore Gateway (the MCP server target `rentals`). */
export function rentalsRuntimeName(prefix: string): string {
  return `${prefix.replaceAll('-', '_')}_rentals`;
}

/**
 * Invocation path of a runtime as AgentCore expects it: the ARN URL-encoded (`:` and `/`).
 * Built with CloudFormation functions, because the ARN is only known at deploy time.
 */
export function runtimeInvocationPath(runtimeArn: string): string {
  const colons = Fn.join('%3A', Fn.split(':', runtimeArn));
  const encoded = Fn.join('%2F', Fn.split('/', colons));
  return Fn.join('', ['/runtimes/', encoded, '/invocations']);
}

/** Full invocation URL of a runtime's default endpoint, as an MCP client or gateway calls it. */
export function runtimeInvocationUrl(region: string, runtimeArn: string): string {
  return Fn.join('', [
    `https://bedrock-agentcore.${region}.amazonaws.com`,
    runtimeInvocationPath(runtimeArn),
    '?qualifier=DEFAULT',
  ]);
}

/** Session tag that carries the customer, the caller's verified `sub`, into a tenant session. */
export const TENANT_TAG = 'customer';

/**
 * Identity policy of the rentals tenant role, which the server assumes once per tool call with
 * the session tag `customer=<sub>`:
 *
 * - `Rentals` (customer data): query, put and update only items whose partition key equals the
 *   session's tag. `Null` is needed because `ForAllValues` is true for a request without a
 *   partition key. No get, scan or delete: rentals are never deleted.
 * - `Unicorns` (shared stock, one lock per rented unicorn): put and delete without returned
 *   values, no read at all, so no session can learn who holds a unicorn. No key condition,
 *   because the stock is shared; the server's write conditions guard the locks.
 *
 * Inside `TransactWriteItems`, each item meets the statement of its own table.
 */
export function rentalsTenantPolicy(
  rentalsTableArn: string,
  unicornsTableArn: string,
): iam.PolicyDocument {
  return new iam.PolicyDocument({
    statements: [
      new iam.PolicyStatement({
        sid: 'OwnRentals',
        actions: ['dynamodb:Query', 'dynamodb:PutItem', 'dynamodb:UpdateItem'],
        resources: [rentalsTableArn],
        conditions: {
          'ForAllValues:StringEquals': {
            'dynamodb:LeadingKeys': [`\${aws:PrincipalTag/${TENANT_TAG}}`],
          },
          Null: { 'dynamodb:LeadingKeys': 'false' },
        },
      }),
      new iam.PolicyStatement({
        sid: 'WriteUnicornLocks',
        actions: ['dynamodb:PutItem', 'dynamodb:DeleteItem'],
        resources: [unicornsTableArn],
        conditions: { StringEqualsIfExists: { 'dynamodb:ReturnValues': 'NONE' } },
      }),
    ],
  });
}

export interface RuntimeStackProps extends StackProps {
  readonly config: AppConfig;
  readonly userPool: cognito.IUserPool;
  /** Directory with the packaged server (`main.py` at the root). */
  readonly codePath: string;
}

/**
 * Two runtimes from the same server code:
 *
 * - `runtime`, the route `/runtime/mcp` without AgentCore Gateway, with Cognito inbound
 *   authorization. The runtime checks every token itself (JWT authorizer against Cognito's
 *   discovery document, audience = public runtime resource URL, at least one of its scopes
 *   `rentals.read` and `rentals.write`, without a client list) and passes the Authorization
 *   header on to the server, which reads the caller from it. Four tools.
 * - `rentalsRuntime`, the MCP server target `rentals` behind AgentCore Gateway, with IAM inbound
 *   authorization: only principals allowed `bedrock-agentcore:InvokeAgentRuntime` on it, which
 *   the sample grants to the gateway's role alone, can call it. The server (SERVER_MODE
 *   `gateway-target`) reads the caller from the argument that the gateway's request interceptor
 *   writes, and offers the three rental tools.
 *
 * Each tool checks its own scope of RESOURCE_URL in the caller's `scope` claim: the runtime's
 * resource URL on the direct route, the gateway's behind the gateway, whose tokens the
 * interceptor passes on.
 *
 * Both serve the same rentals from two DynamoDB tables, `Rentals` and `Unicorns`. Their
 * execution roles have no DynamoDB permissions: per tool call, the server assumes the tenant
 * role with the session tag `customer=<sub>`, and the role's policy (`rentalsTenantPolicy`)
 * limits that session to the customer's own rentals.
 *
 * The default execution role of the L2 construct trusts the service only with
 * `aws:SourceAccount` and `aws:SourceArn` conditions for its runtime.
 */
export class RuntimeStack extends Stack {
  public readonly runtime: agentcore.Runtime;
  /** The runtime behind AgentCore Gateway; IAM inbound authorization. */
  public readonly rentalsRuntime: agentcore.Runtime;
  /** Invocation URL of `rentalsRuntime`, the endpoint of the gateway's MCP server target. */
  public readonly rentalsRuntimeUrl: string;
  /** Rentals per customer: partition key `customer` (the `sub`), sort key `rental`. */
  public readonly rentalsTable: dynamodb.Table;
  /** Shared stock: one lock item per rented unicorn, partition key `unicorn_id`. */
  public readonly unicornsTable: dynamodb.Table;
  /** Role that the server assumes per tool call, tagged with the customer. */
  public readonly rentalsTenantRole: iam.Role;

  constructor(scope: Construct, id: string, props: RuntimeStackProps) {
    super(scope, id, {
      description: 'MCP inbound auth sample: MCP server on AgentCore Runtime with Cognito JWT',
      ...props,
    });
    const { config, userPool, codePath } = props;

    const artifact = agentcore.AgentRuntimeArtifact.fromCodeAsset({
      path: codePath,
      runtime: agentcore.AgentCoreRuntime.PYTHON_3_13,
      entrypoint: ['main.py'],
    });
    const lifecycleConfiguration = {
      idleRuntimeSessionTimeout: Duration.minutes(5),
      maxLifetime: Duration.minutes(30),
    };

    const rentalsTable = new dynamodb.Table(this, 'RentalsTable', {
      partitionKey: { name: 'customer', type: dynamodb.AttributeType.STRING },
      sortKey: { name: 'rental', type: dynamodb.AttributeType.STRING },
      billingMode: dynamodb.BillingMode.PAY_PER_REQUEST,
      removalPolicy: RemovalPolicy.DESTROY,
    });
    const unicornsTable = new dynamodb.Table(this, 'UnicornsTable', {
      partitionKey: { name: 'unicorn_id', type: dynamodb.AttributeType.STRING },
      billingMode: dynamodb.BillingMode.PAY_PER_REQUEST,
      removalPolicy: RemovalPolicy.DESTROY,
    });
    this.rentalsTable = rentalsTable;
    this.unicornsTable = unicornsTable;
    // Both runtimes, same tables. The tenant role trusts the runtimes' execution roles, so it
    // comes after them; the runtimes read its ARN lazily at synthesis.
    const rentalsEnvironment = {
      RENTALS_TABLE: rentalsTable.tableName,
      UNICORNS_TABLE: unicornsTable.tableName,
      RENTALS_REGION: this.region,
      RENTALS_TENANT_ROLE_ARN: Lazy.string({ produce: (): string => tenantRole.roleArn }),
    };

    // SERVER_MODE stays unset (`direct`): caller from the token, four tools.
    const runtime = new agentcore.Runtime(this, 'Runtime', {
      runtimeName: runtimeName(config.prefix),
      description: 'MCP sample server: Unicorn Rentals tools',
      agentRuntimeArtifact: artifact,
      networkConfiguration: agentcore.RuntimeNetworkConfiguration.usingPublicNetwork(),
      protocolConfiguration: agentcore.ProtocolType.MCP,
      authorizerConfiguration: agentcore.RuntimeAuthorizerConfiguration.usingJWT(
        cognitoDiscoveryUrl(config.region, userPool.userPoolId),
        undefined,
        [config.runtimeResourceUrl],
        resourceScopes(config.runtimeResourceUrl),
      ),
      // The token reaches the server only through this allowlist; the server reads `sub` from it.
      requestHeaderConfiguration: { allowlistedHeaders: ['Authorization'] },
      // The runtime contract expects the MCP endpoint on 0.0.0.0:8000/mcp inside the microVM.
      environmentVariables: {
        MCP_HOST: '0.0.0.0',
        RESOURCE_URL: config.runtimeResourceUrl,
        ...rentalsEnvironment,
      },
      lifecycleConfiguration,
    });
    this.runtime = runtime;

    const rentalsRuntime = new agentcore.Runtime(this, 'RentalsRuntime', {
      runtimeName: rentalsRuntimeName(config.prefix),
      description: 'MCP sample server: Unicorn Rentals tools behind AgentCore Gateway',
      agentRuntimeArtifact: artifact,
      networkConfiguration: agentcore.RuntimeNetworkConfiguration.usingPublicNetwork(),
      protocolConfiguration: agentcore.ProtocolType.MCP,
      // IAM (SigV4): no bearer token reaches the server; the gateway's role is the only caller.
      authorizerConfiguration: agentcore.RuntimeAuthorizerConfiguration.usingIAM(),
      environmentVariables: {
        MCP_HOST: '0.0.0.0',
        SERVER_MODE: 'gateway-target',
        RESOURCE_URL: config.gatewayResourceUrl,
        ...rentalsEnvironment,
      },
      lifecycleConfiguration,
    });
    this.rentalsRuntime = rentalsRuntime;
    this.rentalsRuntimeUrl = runtimeInvocationUrl(config.region, rentalsRuntime.agentRuntimeArn);

    // Only the two execution roles may assume it, and only with exactly one session tag,
    // `customer`, that isn't empty. The server sets it to the verified `sub`.
    const executionRoles = [runtime.role, rentalsRuntime.role];
    const tenantRole: iam.Role = new iam.Role(this, 'RentalsTenantRole', {
      description: 'Unicorn Rentals: one session per tool call, tagged with the customer',
      assumedBy: new iam.CompositePrincipal(
        ...executionRoles.map((role) => new iam.ArnPrincipal(role.roleArn)),
      )
        .withSessionTags()
        .withConditions({
          StringLike: { [`aws:RequestTag/${TENANT_TAG}`]: '?*' },
          'ForAllValues:StringEquals': { 'aws:TagKeys': [TENANT_TAG] },
        }),
      inlinePolicies: {
        Rentals: rentalsTenantPolicy(rentalsTable.tableArn, unicornsTable.tableArn),
      },
    });
    this.rentalsTenantRole = tenantRole;
    for (const role of executionRoles) {
      role.addToPrincipalPolicy(
        new iam.PolicyStatement({
          sid: 'AssumeRentalsTenantRole',
          actions: ['sts:AssumeRole', 'sts:TagSession'],
          resources: [tenantRole.roleArn],
        }),
      );
    }

    new CfnOutput(this, 'RuntimeArn', { value: runtime.agentRuntimeArn });
    new CfnOutput(this, 'DirectInvocationUrl', {
      value: runtimeInvocationUrl(config.region, runtime.agentRuntimeArn),
      description: 'Runtime URL without the facade (for the discovery comparison)',
    });
    new CfnOutput(this, 'ResourceUrl', { value: config.runtimeResourceUrl });
    new CfnOutput(this, 'RentalsRuntimeArn', {
      value: rentalsRuntime.agentRuntimeArn,
      description: 'Runtime behind AgentCore Gateway (MCP server target rentals, IAM only)',
    });
    new CfnOutput(this, 'RentalsTableName', { value: rentalsTable.tableName });
    new CfnOutput(this, 'UnicornsTableName', { value: unicornsTable.tableName });
    new CfnOutput(this, 'RentalsTenantRoleArn', { value: tenantRole.roleArn });
  }
}
