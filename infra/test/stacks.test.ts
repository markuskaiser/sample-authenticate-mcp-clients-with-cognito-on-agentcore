import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Annotations, Match, Template } from 'aws-cdk-lib/assertions';
import { beforeAll, describe, expect, it } from 'vitest';
import { Stack } from 'aws-cdk-lib';
import { buildStacks, type SampleStacks } from '../lib/app';
import { readConfig } from '../lib/config';
import { rentalsRuntimePolicy } from '../lib/gateway-stack';
import { assertRuntimeCode, rentalsTenantPolicy } from '../lib/runtime-stack';
import { testApp } from './helpers';

interface Resource {
  Type: string;
  Properties: Record<string, unknown>;
}

const GATEWAY_RESOURCE = 'https://mcp.example.com/mcp';
const RUNTIME_RESOURCE = 'https://mcp.example.com/runtime/mcp';
const RUNTIME_FIXTURE = join(import.meta.dirname, 'fixtures', 'runtime-code');

function build(overrides: Record<string, unknown> = {}) {
  const app = testApp(overrides);
  return buildStacks(app, readConfig(app), RUNTIME_FIXTURE);
}

function allStacks(stacks: SampleStacks): Stack[] {
  return [stacks.certificates, stacks.identity, stacks.gateway, stacks.runtime, stacks.edge];
}

function resources(template: Template, type: string): Resource[] {
  return Object.values(template.findResources(type) as Record<string, Resource>);
}

describe('buildStacks', () => {
  it('names the five stacks after the prefix and places them in their regions', () => {
    const stacks = build();
    expect(
      allStacks(stacks).map((stack) => [stack.stackName, stack.region, stack.account]),
    ).toEqual([
      ['AgentcoreAuthCertificates', 'us-east-1', '111111111111'],
      ['AgentcoreAuthIdentity', 'eu-central-1', '111111111111'],
      ['AgentcoreAuthGateway', 'eu-central-1', '111111111111'],
      ['AgentcoreAuthRuntime', 'eu-central-1', '111111111111'],
      ['AgentcoreAuthEdge', 'eu-central-1', '111111111111'],
    ]);
  });

  it('derives stack and resource names from another prefix', () => {
    const stacks = build({ prefix: 'demo-mcp' });
    expect(allStacks(stacks).map((stack) => stack.stackName)).toEqual([
      'DemoMcpCertificates',
      'DemoMcpIdentity',
      'DemoMcpGateway',
      'DemoMcpRuntime',
      'DemoMcpEdge',
    ]);
    Template.fromStack(stacks.gateway).hasResourceProperties('AWS::BedrockAgentCore::Gateway', {
      Name: 'demo-mcp-gateway',
    });
    Template.fromStack(stacks.runtime).hasResourceProperties('AWS::BedrockAgentCore::Runtime', {
      AgentRuntimeName: 'demo_mcp_mcp',
    });
    Template.fromStack(stacks.runtime).hasResourceProperties('AWS::BedrockAgentCore::Runtime', {
      AgentRuntimeName: 'demo_mcp_rentals',
    });
    Template.fromStack(stacks.identity).hasResourceProperties('AWS::Cognito::UserPool', {
      UserPoolName: 'demo-mcp-users',
    });
  });

  it('deploys the runtime stack before the gateway that targets its runtime', () => {
    const stacks = build();
    Template.fromStack(stacks.gateway); // cross-stack references become dependencies at synthesis
    expect(stacks.gateway.dependencies).toContain(stacks.runtime);
    expect(stacks.runtime.dependencies).not.toContain(stacks.gateway);
  });

  it('resolves every stack without error annotations', () => {
    for (const stack of allStacks(build())) {
      Annotations.fromStack(stack).hasNoError('*', Match.anyValue());
    }
  });

  it('fails with the missing key before creating stacks', () => {
    expect(() => build({ domainName: undefined })).toThrow('Context domainName is required');
  });
});

describe('Certificates', () => {
  it('issues the certificate in us-east-1 for the MCP host with the login host as SAN', () => {
    const { certificates } = build();
    expect(certificates.region).toBe('us-east-1');
    Template.fromStack(certificates).hasResourceProperties('AWS::CertificateManager::Certificate', {
      DomainName: 'mcp.example.com',
      SubjectAlternativeNames: ['auth.example.com'],
      ValidationMethod: 'DNS',
      DomainValidationOptions: Match.arrayWith([
        { DomainName: 'mcp.example.com', HostedZoneId: 'Z0123456789EXAMPLE' },
      ]),
    });
  });

  it('has no SAN with a Cognito domain prefix', () => {
    const { certificates } = build({
      authDomainName: undefined,
      cognitoDomainPrefix: 'my-sample-login',
    });
    Template.fromStack(certificates).hasResourceProperties('AWS::CertificateManager::Certificate', {
      DomainName: 'mcp.example.com',
      SubjectAlternativeNames: Match.absent(),
    });
  });
});

describe('Identity', () => {
  let template: Template;

  beforeAll(() => {
    template = Template.fromStack(build().identity);
  });

  it('creates users by the operator only', () => {
    template.hasResourceProperties('AWS::Cognito::UserPool', {
      UserPoolName: 'agentcore-auth-users',
      AdminCreateUserConfig: { AllowAdminCreateUserOnly: true },
      UsernameAttributes: ['email'],
      UserPoolTier: 'ESSENTIALS',
      DeletionProtection: 'INACTIVE',
    });
  });

  it('has one resource server per MCP resource with the read and the write scope', () => {
    for (const identifier of [GATEWAY_RESOURCE, RUNTIME_RESOURCE]) {
      template.hasResourceProperties('AWS::Cognito::UserPoolResourceServer', {
        Identifier: identifier,
        Scopes: [
          { ScopeName: 'rentals.read', ScopeDescription: 'View your rentals and profile' },
          { ScopeName: 'rentals.write', ScopeDescription: 'Rent and return unicorns' },
        ],
      });
    }
    template.resourceCountIs('AWS::Cognito::UserPoolResourceServer', 2);
  });

  it('creates five clients (four pre-registered + cimd-base)', () => {
    template.resourceCountIs('AWS::Cognito::UserPoolClient', 5);
    const clientNamed = (name: string) =>
      JSON.stringify(
        Object.values(
          template.findResources('AWS::Cognito::UserPoolClient', {
            Properties: { ClientName: name },
          }),
        )[0],
      );
    // Four pre-registered clients scoped to one resource server each.
    for (const name of ['pre-runtime-claude', 'pre-runtime-local']) {
      const client = clientNamed(name);
      expect(client).toContain('RuntimeResourceServer');
      expect(client).not.toContain('GatewayResourceServer');
    }
    for (const name of ['pre-gateway-claude', 'pre-gateway-local']) {
      const client = clientNamed(name);
      expect(client).toContain('GatewayResourceServer');
      expect(client).not.toContain('RuntimeResourceServer');
    }
    // cimd-base holds scopes of both resource servers.
    const cimdBase = clientNamed('cimd-base');
    expect(cimdBase).toContain('GatewayResourceServer');
    expect(cimdBase).toContain('RuntimeResourceServer');
  });

  it('gives Claude clients a secret and makes local clients public with loopback rotation (D24)', () => {
    const byName = Object.fromEntries(
      resources(template, 'AWS::Cognito::UserPoolClient').map((client) => [
        client.Properties.ClientName as string,
        client.Properties,
      ]),
    );
    for (const name of ['pre-gateway-claude', 'pre-runtime-claude']) {
      expect(byName[name]).toMatchObject({
        GenerateSecret: true,
        CallbackURLs: ['https://claude.ai/api/mcp/auth_callback'],
      });
      expect(byName[name]).not.toHaveProperty('RefreshTokenRotation');
    }
    for (const name of ['pre-gateway-local', 'pre-runtime-local']) {
      expect(byName[name]).toMatchObject({
        GenerateSecret: false,
        CallbackURLs: ['http://localhost/oauth/callback', 'http://127.0.0.1/oauth/callback'],
        RefreshTokenRotation: { Feature: 'ENABLED', RetryGracePeriodSeconds: 10 },
      });
    }
    for (const client of Object.values(byName)) {
      expect(client).toMatchObject({
        AllowedOAuthFlows: ['code'],
        AllowedOAuthFlowsUserPoolClient: true,
        PreventUserExistenceErrors: 'ENABLED',
        EnableTokenRevocation: true,
        AccessTokenValidity: 60,
        IdTokenValidity: 60,
      });
    }
  });

  it('brands every client for managed login version 2', () => {
    // Five clients = five branding entries.
    template.resourceCountIs('AWS::Cognito::ManagedLoginBranding', 5);
    template.hasResourceProperties('AWS::Cognito::UserPoolDomain', {
      Domain: 'auth.example.com',
      ManagedLoginVersion: 2,
    });
    template.hasResourceProperties('AWS::Route53::RecordSet', {
      Name: 'auth.example.com.',
      Type: 'A',
    });
  });

  it('references the us-east-1 certificate with Fn::GetStackOutput', () => {
    const domain = resources(template, 'AWS::Cognito::UserPoolDomain')[0]!;
    expect(domain.Properties.CustomDomainConfig).toEqual({
      CertificateArn: {
        'Fn::GetStackOutput': expect.objectContaining({
          StackName: 'AgentcoreAuthCertificates',
          Region: 'us-east-1',
        }) as unknown,
      },
    });
  });

  it('uses the Cognito domain prefix without an alias record', () => {
    const prefixTemplate = Template.fromStack(
      build({ authDomainName: undefined, cognitoDomainPrefix: 'my-sample-login' }).identity,
    );
    prefixTemplate.hasResourceProperties('AWS::Cognito::UserPoolDomain', {
      Domain: 'my-sample-login',
      ManagedLoginVersion: 2,
      CustomDomainConfig: Match.absent(),
    });
    prefixTemplate.resourceCountIs('AWS::Route53::RecordSet', 0);
  });

  it('sets TRUSTED_REDIRECT_HOSTS=[] on the trigger and reaper by default', () => {
    const guardFunctions = resources(template, 'AWS::Lambda::Function').filter((fn) => {
      const h = fn.Properties.Handler as string;
      return h === 'trigger.handler' || h === 'reaper.handler';
    });
    for (const fn of guardFunctions) {
      const env = (fn.Properties.Environment as { Variables: Record<string, unknown> }).Variables;
      expect(env.TRUSTED_REDIRECT_HOSTS).toBe('[]');
    }
  });

  it('passes trustedRedirectHosts to the trigger and reaper when set', () => {
    const identityTemplate = Template.fromStack(
      build({ trustedRedirectHosts: ['app.example.com', 'ci.example.com'] }).identity,
    );
    const guardFunctions = resources(identityTemplate, 'AWS::Lambda::Function').filter((fn) => {
      const h = fn.Properties.Handler as string;
      return h === 'trigger.handler' || h === 'reaper.handler';
    });
    for (const fn of guardFunctions) {
      const env = (fn.Properties.Environment as { Variables: Record<string, unknown> }).Variables;
      expect(env.TRUSTED_REDIRECT_HOSTS).toBe('["app.example.com","ci.example.com"]');
    }
  });
});

describe('rentalsRuntimePolicy', () => {
  it('allows the gateway role and denies everyone else, AWS pattern for a gateway-only runtime', () => {
    const role = 'arn:aws:iam::111111111111:role/gateway-role';
    const runtime = 'arn:aws:bedrock-agentcore:eu-central-1:111111111111:runtime/rentals-1';
    const document = rentalsRuntimePolicy(role, runtime);
    expect(document.validateForResourcePolicy()).toEqual([]);
    expect(new Stack().resolve(document)).toEqual({
      Version: '2012-10-17',
      Statement: [
        {
          Sid: 'AllowGatewayRole',
          Effect: 'Allow',
          Principal: { AWS: role },
          Action: 'bedrock-agentcore:InvokeAgentRuntime',
          Resource: runtime,
        },
        {
          Sid: 'DenyOtherPrincipals',
          Effect: 'Deny',
          Principal: { AWS: '*' },
          Action: 'bedrock-agentcore:InvokeAgentRuntime',
          Resource: runtime,
          Condition: { ArnNotEquals: { 'aws:PrincipalArn': role } },
        },
      ],
    });
  });
});

describe('rentalsTenantPolicy', () => {
  it('limits a session to its customer in Rentals and to blind lock writes in Unicorns', () => {
    const rentals = 'arn:aws:dynamodb:eu-central-1:111111111111:table/rentals-1';
    const unicorns = 'arn:aws:dynamodb:eu-central-1:111111111111:table/unicorns-1';
    const document = rentalsTenantPolicy(rentals, unicorns);
    expect(document.validateForIdentityPolicy()).toEqual([]);
    expect(new Stack().resolve(document)).toEqual({
      Version: '2012-10-17',
      Statement: [
        {
          Sid: 'OwnRentals',
          Effect: 'Allow',
          Action: ['dynamodb:Query', 'dynamodb:PutItem', 'dynamodb:UpdateItem'],
          Resource: rentals,
          Condition: {
            'ForAllValues:StringEquals': {
              'dynamodb:LeadingKeys': ['${aws:PrincipalTag/customer}'],
            },
            // ForAllValues is true for a request without a partition key.
            Null: { 'dynamodb:LeadingKeys': 'false' },
          },
        },
        {
          Sid: 'WriteUnicornLocks',
          Effect: 'Allow',
          Action: ['dynamodb:PutItem', 'dynamodb:DeleteItem'],
          Resource: unicorns,
          Condition: { StringEqualsIfExists: { 'dynamodb:ReturnValues': 'NONE' } },
        },
      ],
    });
  });
});

describe('Gateway', () => {
  let template: Template;

  beforeAll(() => {
    template = Template.fromStack(build().gateway);
  });

  it('checks the gateway audience and scope without a client list', () => {
    const gateway = resources(template, 'AWS::BedrockAgentCore::Gateway')[0]!;
    expect(gateway.Properties).toMatchObject({
      Name: 'agentcore-auth-gateway',
      AuthorizerType: 'CUSTOM_JWT',
      ProtocolType: 'MCP',
      AuthorizerConfiguration: {
        CustomJWTAuthorizer: {
          AllowedAudience: [GATEWAY_RESOURCE],
          AllowedScopes: [`${GATEWAY_RESOURCE}/rentals.read`, `${GATEWAY_RESOURCE}/rentals.write`],
        },
      },
    });
    const authorizer = JSON.stringify(gateway.Properties.AuthorizerConfiguration);
    expect(authorizer).toContain('https://cognito-idp.eu-central-1.amazonaws.com/');
    expect(authorizer).toContain('/.well-known/openid-configuration');
    expect(authorizer).not.toContain('AllowedClients');
  });

  it('tells agents that the rental tools act for the signed-in customer', () => {
    const gateway = resources(template, 'AWS::BedrockAgentCore::Gateway')[0]!;
    const protocol = JSON.stringify(gateway.Properties.ProtocolConfiguration);
    expect(protocol).toContain(
      'Unicorn Rentals: rentals___list_unicorns shows your rentals, rentals___rent_unicorn ' +
        'and rentals___return_unicorn rent and return unicorns for the signed-in customer; ' +
        'account___show_profile shows the signed-in caller.',
    );
    expect(protocol).not.toContain('OK (demo)');
  });

  it('advertises the public MCP host in its own challenge and metadata', () => {
    template.hasResourceProperties('AWS::BedrockAgentCore::Gateway', {
      DomainOverride: { DefaultDomain: 'mcp.example.com' },
    });
  });

  it('passes the request headers to the request interceptor', () => {
    template.hasResourceProperties('AWS::BedrockAgentCore::Gateway', {
      InterceptorConfigurations: [
        {
          InterceptionPoints: ['REQUEST'],
          InputConfiguration: { PassRequestHeaders: true },
          Interceptor: {
            Lambda: { Arn: { 'Fn::GetAtt': [Match.stringLikeRegexp('^Interceptor'), 'Arn'] } },
          },
        },
      ],
    });
  });

  it('trusts the service only for gateways of this account and name', () => {
    template.hasResourceProperties('AWS::IAM::Role', {
      AssumeRolePolicyDocument: {
        Statement: [
          {
            Action: 'sts:AssumeRole',
            Effect: 'Allow',
            Principal: { Service: 'bedrock-agentcore.amazonaws.com' },
            Condition: {
              StringEquals: { 'aws:SourceAccount': '111111111111' },
              ArnLike: {
                'aws:SourceArn':
                  'arn:aws:bedrock-agentcore:eu-central-1:111111111111:gateway/agentcore-auth-gateway-*',
              },
            },
          },
        ],
      },
    });
  });

  it('lets the gateway role invoke the two functions and the rentals runtime, nothing else', () => {
    const policies = resources(template, 'AWS::IAM::Policy').filter((policy) =>
      JSON.stringify(policy.Properties.Roles).includes('GatewayRole'),
    );
    expect(policies).toHaveLength(1);
    const statements = (
      policies[0]!.Properties.PolicyDocument as {
        Statement: { Action: unknown; Effect: string; Resource: unknown[] }[];
      }
    ).Statement;
    expect(statements.map((statement) => [statement.Action, statement.Effect])).toEqual([
      ['lambda:InvokeFunction', 'Allow'],
      ['bedrock-agentcore:InvokeAgentRuntime', 'Allow'],
    ]);
    for (const resource of statements[0]!.Resource) {
      expect(JSON.stringify(resource)).toMatch(/"(Interceptor|Tools)[0-9A-F]{8}","Arn"/);
    }
    for (const resource of statements[1]!.Resource) {
      expect(JSON.stringify(resource)).toContain('RentalsRuntime');
      expect(JSON.stringify(resource)).not.toMatch(/"Runtime[0-9A-F]{8}/);
    }
    const functionIds = Object.keys(template.findResources('AWS::Lambda::Function'));
    expect(functionIds).toHaveLength(2);
  });

  it('denies every principal but the gateway role on the rentals runtime', () => {
    const [policy, ...others] = resources(template, 'AWS::BedrockAgentCore::ResourcePolicy');
    expect(others).toHaveLength(0);
    expect(JSON.stringify(policy!.Properties.ResourceArn)).toContain('RentalsRuntime');
    // The policy is a JSON string with references in it; name each reference to parse it.
    const parts = (policy!.Properties.Policy as { 'Fn::Join': [string, unknown[]] })['Fn::Join'][1];
    const document = JSON.parse(
      parts
        .map((part) => {
          if (typeof part === 'string') return part;
          const ref = part as {
            'Fn::GetAtt'?: [string, string];
            'Fn::GetStackOutput'?: { OutputName: string };
          };
          return ref['Fn::GetAtt']
            ? `<${ref['Fn::GetAtt'].join('.')}>`
            : `<${ref['Fn::GetStackOutput']!.OutputName}>`;
        })
        .join(''),
    ) as { Statement: { Principal: { AWS: string }; Resource: string }[] };
    const role = document.Statement[0]!.Principal.AWS;
    const runtime = document.Statement[0]!.Resource;
    expect(role).toMatch(/^<GatewayRole[0-9A-F]{8}\.Arn>$/);
    expect(runtime).toMatch(/^<PublishOutputFnGetAttRentalsRuntime[0-9A-F]{8}AgentRuntimeArn/);
    expect(document.Statement[1]).toMatchObject({
      Effect: 'Deny',
      Principal: { AWS: '*' },
      Resource: runtime,
      Condition: { ArnNotEquals: { 'aws:PrincipalArn': role } },
    });
  });

  it('serves show_profile from the Lambda target account', () => {
    const targets = resources(template, 'AWS::BedrockAgentCore::GatewayTarget');
    expect(targets.map((target) => target.Properties.Name).sort()).toEqual(['account', 'rentals']);
    const account = targets.find((target) => target.Properties.Name === 'account')!;
    const schema = (
      account.Properties.TargetConfiguration as {
        Mcp: { Lambda: { ToolSchema: { InlinePayload: { Name: string }[] } } };
      }
    ).Mcp.Lambda.ToolSchema.InlinePayload;
    expect(schema.map((tool) => tool.Name)).toEqual(['show_profile']);
  });

  it('keeps the logical ID of the former rentals Lambda target, so the rename updates in place', () => {
    const ids = Object.keys(
      template.findResources('AWS::BedrockAgentCore::GatewayTarget', {
        Properties: { Name: 'account' },
      }),
    );
    expect(ids).toEqual([expect.stringMatching(/^GatewayToolsTarget[0-9A-F]{8}$/)]);
  });

  it('serves the rental tools from the IAM runtime through the MCP server target rentals', () => {
    const [id, rentals] = Object.entries(
      template.findResources('AWS::BedrockAgentCore::GatewayTarget', {
        Properties: { Name: 'rentals' },
      }) as Record<string, Resource & { DependsOn?: string[] }>,
    )[0]!;
    expect(id).toMatch(/^GatewayRentalsTarget/);
    expect(rentals.Properties.CredentialProviderConfigurations).toEqual([
      {
        CredentialProviderType: 'GATEWAY_IAM_ROLE',
        CredentialProvider: {
          IamCredentialProvider: { Service: 'bedrock-agentcore', Region: 'eu-central-1' },
        },
      },
    ]);
    const endpoint = JSON.stringify(
      (rentals.Properties.TargetConfiguration as { Mcp: { McpServer: { Endpoint: unknown } } }).Mcp
        .McpServer.Endpoint,
    );
    expect(endpoint).toContain('https://bedrock-agentcore.eu-central-1.amazonaws.com/runtimes/');
    expect(endpoint).toContain('RentalsRuntime');
    expect(endpoint).toContain('/invocations?qualifier=DEFAULT');
    // Created after the rename frees the name, after the role may invoke the runtime and after
    // the runtime refuses everyone else.
    expect(rentals.DependsOn).toEqual(
      expect.arrayContaining([
        expect.stringMatching(/^GatewayToolsTarget/),
        expect.stringMatching(/^GatewayRoleDefaultPolicy/),
        'RentalsRuntimePolicy',
      ]),
    );
  });

  it('runs both functions on Node.js 22 with one-week logs and the user pool for the interceptor', () => {
    template.allResourcesProperties('AWS::Lambda::Function', {
      Runtime: 'nodejs22.x',
      Architectures: ['arm64'],
      Handler: 'index.handler',
    });
    template.allResourcesProperties('AWS::Logs::LogGroup', { RetentionInDays: 7 });
    const interceptor = Object.values(
      template.findResources('AWS::Lambda::Function', {
        Properties: {
          Description: Match.stringLikeRegexp('request interceptor'),
          Environment: { Variables: { USER_POOL_ID: Match.anyValue() } },
        },
      }),
    );
    expect(interceptor).toHaveLength(1);
  });

  it("gives show_profile the gateway's resource URL for its scope check", () => {
    const tools = Object.values(
      template.findResources('AWS::Lambda::Function', {
        Properties: { Description: Match.stringLikeRegexp('show_profile') },
      }),
    ) as { Properties: { Environment: { Variables: Record<string, unknown> } } }[];
    expect(tools).toHaveLength(1);
    expect(tools[0]!.Properties.Environment.Variables).toEqual({ RESOURCE_URL: GATEWAY_RESOURCE });
  });
});

describe('Runtime', () => {
  let template: Template;

  beforeAll(() => {
    template = Template.fromStack(build().runtime);
  });

  function runtimeNamed(name: string): Resource {
    const runtime = resources(template, 'AWS::BedrockAgentCore::Runtime').find(
      (resource) => resource.Properties.AgentRuntimeName === name,
    );
    if (!runtime) throw new Error(`no runtime ${name}`);
    return runtime;
  }

  function logicalId(type: string, prefix: string): string {
    const ids = Object.keys(template.findResources(type)).filter((id) => id.startsWith(prefix));
    if (ids.length !== 1) throw new Error(`expected one ${type} ${prefix}*, found ${ids.length}`);
    return ids[0]!;
  }

  function rentalsEnvironment(): Record<string, unknown> {
    return {
      RENTALS_TABLE: { Ref: logicalId('AWS::DynamoDB::Table', 'RentalsTable') },
      UNICORNS_TABLE: { Ref: logicalId('AWS::DynamoDB::Table', 'UnicornsTable') },
      RENTALS_REGION: 'eu-central-1',
      RENTALS_TENANT_ROLE_ARN: {
        'Fn::GetAtt': [logicalId('AWS::IAM::Role', 'RentalsTenantRole'), 'Arn'],
      },
    };
  }

  it('runs the direct server with MCP, the Cognito authorizer and the Authorization header', () => {
    const runtime = runtimeNamed('agentcore_auth_mcp');
    expect(runtime.Properties.EnvironmentVariables).toEqual({
      MCP_HOST: '0.0.0.0',
      RESOURCE_URL: RUNTIME_RESOURCE,
      ...rentalsEnvironment(),
    });
    expect(runtime.Properties).toMatchObject({
      AgentRuntimeName: 'agentcore_auth_mcp',
      ProtocolConfiguration: 'MCP',
      RequestHeaderConfiguration: { RequestHeaderAllowlist: ['Authorization'] },
      AuthorizerConfiguration: {
        CustomJWTAuthorizer: {
          AllowedAudience: [RUNTIME_RESOURCE],
          AllowedScopes: [`${RUNTIME_RESOURCE}/rentals.read`, `${RUNTIME_RESOURCE}/rentals.write`],
        },
      },
    });
    const authorizer = JSON.stringify(runtime.Properties.AuthorizerConfiguration);
    expect(authorizer).toContain('/.well-known/openid-configuration');
    expect(authorizer).not.toContain('AllowedClients');
  });

  it('runs the gateway target from the same code with IAM only and without the token header', () => {
    const rentals = runtimeNamed('agentcore_auth_rentals');
    const direct = runtimeNamed('agentcore_auth_mcp');
    expect(rentals.Properties.ProtocolConfiguration).toBe('MCP');
    expect(rentals.Properties.EnvironmentVariables).toEqual({
      MCP_HOST: '0.0.0.0',
      SERVER_MODE: 'gateway-target',
      // Behind the gateway, the tokens are the gateway's, so are the scopes the tools check.
      RESOURCE_URL: GATEWAY_RESOURCE,
      ...rentalsEnvironment(),
    });
    // Without a JWT authorizer, AgentCore Runtime accepts IAM (SigV4) calls only.
    expect(rentals.Properties.AuthorizerConfiguration).toBeUndefined();
    expect(rentals.Properties.RequestHeaderConfiguration).toBeUndefined();
    expect(rentals.Properties.AgentRuntimeArtifact).toEqual(direct.Properties.AgentRuntimeArtifact);
  });

  it('trusts the service only for each runtime in this account', () => {
    const roles = resources(template, 'AWS::IAM::Role').filter((role) =>
      JSON.stringify(role.Properties.AssumeRolePolicyDocument).includes(
        'bedrock-agentcore.amazonaws.com',
      ),
    );
    expect(roles).toHaveLength(2);
    const trusts = roles.map((role) => JSON.stringify(role.Properties.AssumeRolePolicyDocument));
    for (const trust of trusts) {
      expect(trust).toContain('"aws:SourceAccount":"111111111111"');
      expect(trust).toContain('aws:SourceArn');
    }
    for (const name of ['agentcore_auth_mcp', 'agentcore_auth_rentals']) {
      const arn = `arn:aws:bedrock-agentcore:eu-central-1:111111111111:runtime/${name}`;
      expect(trusts.filter((trust) => trust.includes(arn))).toHaveLength(1);
    }
  });

  it('keeps rentals and locks in two on-demand tables that go with the stack', () => {
    const tables = template.findResources('AWS::DynamoDB::Table') as Record<
      string,
      Resource & { DeletionPolicy?: string }
    >;
    expect(Object.keys(tables)).toHaveLength(2);
    const rentals = tables[logicalId('AWS::DynamoDB::Table', 'RentalsTable')]!;
    const unicorns = tables[logicalId('AWS::DynamoDB::Table', 'UnicornsTable')]!;
    // Nothing else: AWS owned encryption, no indexes, no streams, no resource policy.
    expect(rentals.Properties).toEqual({
      AttributeDefinitions: [
        { AttributeName: 'customer', AttributeType: 'S' },
        { AttributeName: 'rental', AttributeType: 'S' },
      ],
      BillingMode: 'PAY_PER_REQUEST',
      KeySchema: [
        { AttributeName: 'customer', KeyType: 'HASH' },
        { AttributeName: 'rental', KeyType: 'RANGE' },
      ],
    });
    expect(unicorns.Properties).toEqual({
      AttributeDefinitions: [{ AttributeName: 'unicorn_id', AttributeType: 'S' }],
      BillingMode: 'PAY_PER_REQUEST',
      KeySchema: [{ AttributeName: 'unicorn_id', KeyType: 'HASH' }],
    });
    expect([rentals.DeletionPolicy, unicorns.DeletionPolicy]).toEqual(['Delete', 'Delete']);
  });

  it('lets only the two execution roles assume the tenant role, tagged with one customer', () => {
    const tenant = (template.findResources('AWS::IAM::Role') as Record<string, Resource>)[
      logicalId('AWS::IAM::Role', 'RentalsTenantRole')
    ]!;
    const executionRoles = ['RuntimeExecutionRole', 'RentalsRuntimeExecutionRole'].map(
      (prefix) => ({ 'Fn::GetAtt': [logicalId('AWS::IAM::Role', prefix), 'Arn'] }),
    );
    const trust = tenant.Properties.AssumeRolePolicyDocument as {
      Statement: { Principal: { AWS: unknown[] } }[];
    };
    expect(trust.Statement).toHaveLength(1);
    expect(trust.Statement[0]).toMatchObject({
      Effect: 'Allow',
      Action: ['sts:AssumeRole', 'sts:TagSession'],
      Condition: {
        StringLike: { 'aws:RequestTag/customer': '?*' },
        'ForAllValues:StringEquals': { 'aws:TagKeys': ['customer'] },
      },
    });
    expect(trust.Statement[0]!.Principal.AWS).toEqual(expect.arrayContaining(executionRoles));
    expect(trust.Statement[0]!.Principal.AWS).toHaveLength(2);
  });

  it('gives DynamoDB access to the tenant role only, through rentalsTenantPolicy', () => {
    const tenantId = logicalId('AWS::IAM::Role', 'RentalsTenantRole');
    const tenant = (template.findResources('AWS::IAM::Role') as Record<string, Resource>)[
      tenantId
    ]!;
    const stack = build().runtime;
    const expected: unknown = stack.resolve(
      rentalsTenantPolicy(stack.rentalsTable.tableArn, stack.unicornsTable.tableArn),
    );
    expect(tenant.Properties.Policies).toEqual([
      { PolicyName: 'Rentals', PolicyDocument: expected },
    ]);
    // The execution roles may assume the tenant role and touch no table themselves.
    const policies = resources(template, 'AWS::IAM::Policy');
    expect(JSON.stringify(policies)).not.toContain('dynamodb:');
    for (const prefix of ['RuntimeExecutionRole', 'RentalsRuntimeExecutionRole']) {
      const policy = policies.find((candidate) =>
        JSON.stringify(candidate.Properties.Roles).includes(logicalId('AWS::IAM::Role', prefix)),
      )!;
      const statements = (policy.Properties.PolicyDocument as { Statement: { Sid?: string }[] })
        .Statement;
      expect(statements.find((statement) => statement.Sid === 'AssumeRentalsTenantRole')).toEqual({
        Sid: 'AssumeRentalsTenantRole',
        Effect: 'Allow',
        Action: ['sts:AssumeRole', 'sts:TagSession'],
        Resource: { 'Fn::GetAtt': [tenantId, 'Arn'] },
      });
    }
  });

  it('outputs the table names and the tenant role', () => {
    const outputs = template.toJSON() as { Outputs: Record<string, unknown> };
    expect(Object.keys(outputs.Outputs)).toEqual(
      expect.arrayContaining(['RentalsTableName', 'UnicornsTableName', 'RentalsTenantRoleArn']),
    );
  });

  it('refuses a code directory without main.py', () => {
    const empty = mkdtempSync(join(tmpdir(), 'runtime-code-'));
    expect(() => assertRuntimeCode(empty)).toThrow('npm run build:mcp-server');
    expect(assertRuntimeCode(RUNTIME_FIXTURE)).toBe(RUNTIME_FIXTURE);
  });
});

type DistributionConfig = {
  DefaultCacheBehavior: Record<string, unknown>;
  CacheBehaviors: Record<string, unknown>[];
  Origins: {
    Id: string;
    DomainName: unknown;
    CustomOriginConfig: Record<string, unknown>;
    OriginCustomHeaders?: { HeaderName: string; HeaderValue: string }[];
  }[];
  Aliases: string[];
  ViewerCertificate: Record<string, unknown>;
};

describe('Edge (cognito mode)', () => {
  let template: Template;
  let config: DistributionConfig;

  beforeAll(() => {
    template = Template.fromStack(build({ authServerMetadata: 'cognito' }).edge);
    const distribution = resources(template, 'AWS::CloudFront::Distribution')[0]!;
    config = distribution.Properties.DistributionConfig as DistributionConfig;
  });

  it('serves the MCP host with the us-east-1 certificate', () => {
    expect(config.Aliases).toEqual(['mcp.example.com']);
    expect(config.ViewerCertificate.AcmCertificateArn).toEqual({
      'Fn::GetStackOutput': expect.objectContaining({
        StackName: 'AgentcoreAuthCertificates',
        Region: 'us-east-1',
      }) as unknown,
    });
    expect(config).toMatchObject({ HttpVersion: 'http2and3', PriceClass: 'PriceClass_100' });
  });

  it('proxies the default route to the gateway without caching, without the Host header, and with no function', () => {
    expect(config.DefaultCacheBehavior).toMatchObject({
      ViewerProtocolPolicy: 'https-only',
      // Managed policies CachingDisabled and AllViewerExceptHostHeader.
      CachePolicyId: '4135ea2d-6df8-44a3-9df3-4b5a84be39ad',
      OriginRequestPolicyId: 'b689b0a8-53d0-40ab-baf2-68738e2966ac',
    });
    expect(config.DefaultCacheBehavior).not.toHaveProperty('FunctionAssociations');
    const gatewayOrigin = config.Origins.find(
      (origin) => origin.Id === config.DefaultCacheBehavior.TargetOriginId,
    )!;
    expect(JSON.stringify(gatewayOrigin.DomainName)).toContain('Fn::Split');
    expect(gatewayOrigin.CustomOriginConfig.OriginProtocolPolicy).toBe('https-only');
    // The gateway learns its public host from the origin custom header (F7, D10).
    expect(gatewayOrigin.OriginCustomHeaders).toEqual([
      {
        HeaderName: 'x-amzn-bedrock-agentcore-gateway-domain',
        HeaderValue: 'mcp.example.com',
      },
    ]);
  });

  it('serves the runtime metadata at the edge and routes /runtime/* to AgentCore Runtime', () => {
    const byPattern = Object.fromEntries(
      config.CacheBehaviors.map((behavior) => [behavior.PathPattern as string, behavior]),
    );
    expect(Object.keys(byPattern).sort()).toEqual([
      '/.well-known/oauth-protected-resource/runtime/mcp',
      '/runtime/*',
    ]);
    const metadataBehavior = byPattern['/.well-known/oauth-protected-resource/runtime/mcp']!;
    expect(metadataBehavior).toMatchObject({
      AllowedMethods: ['GET', 'HEAD'],
      CachePolicyId: '4135ea2d-6df8-44a3-9df3-4b5a84be39ad',
      FunctionAssociations: [{ EventType: 'viewer-request' }],
    });
    const runtimeBehavior = byPattern['/runtime/*']!;
    expect(runtimeBehavior).toMatchObject({
      ViewerProtocolPolicy: 'https-only',
      CachePolicyId: '4135ea2d-6df8-44a3-9df3-4b5a84be39ad',
      OriginRequestPolicyId: 'b689b0a8-53d0-40ab-baf2-68738e2966ac',
    });
    const runtimeOrigin = config.Origins.find(
      (origin) => origin.Id === runtimeBehavior.TargetOriginId,
    )!;
    expect(runtimeOrigin.DomainName).toBe('bedrock-agentcore.eu-central-1.amazonaws.com');
  });

  it('has two CloudFront Functions on runtime 2.0: runtime challenge and runtime metadata', () => {
    const functions = resources(template, 'AWS::CloudFront::Function');
    expect(functions).toHaveLength(2);
    for (const fn of functions) {
      expect(fn.Properties.FunctionConfig).toMatchObject({ Runtime: 'cloudfront-js-2.0' });
    }
    const runtimeRoute = functions.find((fn) =>
      JSON.stringify(fn.Properties.FunctionCode).includes('/runtimes/'),
    )!;
    const code = JSON.stringify(runtimeRoute.Properties.FunctionCode);
    expect(code).toContain('Fn::GetStackOutput');
    expect(code).toContain('qualifier');
  });

  it('runtime metadata function names the Cognito issuer as authorization server', () => {
    const functions = resources(template, 'AWS::CloudFront::Function');
    const metadataFn = functions.find(
      (fn) => !JSON.stringify(fn.Properties.FunctionCode).includes('/runtimes/'),
    )!;
    const code = JSON.stringify(metadataFn.Properties.FunctionCode);
    expect(code).toContain('cognito-idp');
    expect(code).toContain('https://mcp.example.com/runtime/mcp');
  });

  it('creates A and AAAA aliases for the MCP host', () => {
    for (const type of ['A', 'AAAA']) {
      template.hasResourceProperties('AWS::Route53::RecordSet', {
        Name: 'mcp.example.com.',
        Type: type,
        HostedZoneId: 'Z0123456789EXAMPLE',
      });
    }
  });
});

describe('Edge (facade mode)', () => {
  let template: Template;
  let config: DistributionConfig;

  beforeAll(() => {
    // Default mode is facade; build() uses the example context which omits authServerMetadata.
    template = Template.fromStack(build().edge);
    const distribution = resources(template, 'AWS::CloudFront::Distribution')[0]!;
    config = distribution.Properties.DistributionConfig as DistributionConfig;
  });

  it('proxies the default route to the gateway with no function and the domain origin header', () => {
    expect(config.DefaultCacheBehavior).not.toHaveProperty('FunctionAssociations');
    const gatewayOrigin = config.Origins.find(
      (origin) => origin.Id === config.DefaultCacheBehavior.TargetOriginId,
    )!;
    // The gateway still learns its public host from the origin custom header (F7, D10).
    expect(gatewayOrigin.OriginCustomHeaders).toEqual([
      {
        HeaderName: 'x-amzn-bedrock-agentcore-gateway-domain',
        HeaderValue: 'mcp.example.com',
      },
    ]);
  });

  it('routes protected resource metadata, auth server metadata and runtime route', () => {
    const byPattern = Object.fromEntries(
      config.CacheBehaviors.map((behavior) => [behavior.PathPattern as string, behavior]),
    );
    expect(Object.keys(byPattern).sort()).toEqual([
      '/.well-known/oauth-authorization-server',
      '/.well-known/oauth-protected-resource*',
      '/.well-known/openid-configuration',
      '/runtime/*',
    ]);
    // Metadata behaviors use GET/HEAD only, caching disabled, and a viewer-request function.
    for (const path of [
      '/.well-known/oauth-authorization-server',
      '/.well-known/oauth-protected-resource*',
      '/.well-known/openid-configuration',
    ]) {
      expect(byPattern[path]).toMatchObject({
        AllowedMethods: ['GET', 'HEAD'],
        CachePolicyId: '4135ea2d-6df8-44a3-9df3-4b5a84be39ad',
        FunctionAssociations: [{ EventType: 'viewer-request' }],
      });
    }
    const runtimeBehavior = byPattern['/runtime/*']!;
    expect(runtimeBehavior).toMatchObject({
      ViewerProtocolPolicy: 'https-only',
      CachePolicyId: '4135ea2d-6df8-44a3-9df3-4b5a84be39ad',
      OriginRequestPolicyId: 'b689b0a8-53d0-40ab-baf2-68738e2966ac',
    });
  });

  it('has three CloudFront Functions on runtime 2.0: protected resource, auth server and runtime route', () => {
    const functions = resources(template, 'AWS::CloudFront::Function');
    expect(functions).toHaveLength(3);
    for (const fn of functions) {
      expect(fn.Properties.FunctionConfig).toMatchObject({ Runtime: 'cloudfront-js-2.0' });
    }
  });

  it('protected resource function names the facade host as authorization server for gateway and runtime', () => {
    const functions = resources(template, 'AWS::CloudFront::Function');
    // The protected resource function uses `var DOCUMENTS`; the runtime route uses `var CHALLENGE`.
    const prFn = functions.find((fn) =>
      JSON.stringify(fn.Properties.FunctionCode).includes('var DOCUMENTS'),
    )!;
    const code = JSON.stringify(prFn.Properties.FunctionCode);
    // Both resource URLs are present.
    expect(code).toContain('https://mcp.example.com/mcp');
    expect(code).toContain('https://mcp.example.com/runtime/mcp');
    // authorization_servers is present and points to the facade; Cognito issuer is absent.
    expect(code).toContain('authorization_servers');
    expect(code).toContain('https://mcp.example.com');
    expect(code).not.toContain('cognito-idp');
  });

  it('authorization server function sets issuer = facade host, lists none and CIMD flag', () => {
    const functions = resources(template, 'AWS::CloudFront::Function');
    const asFn = functions.find((fn) =>
      JSON.stringify(fn.Properties.FunctionCode).includes('client_id_metadata_document_supported'),
    )!;
    // Avoid quote-based assertions: JSON.stringify double-escapes quotes because userPoolId
    // is a CFN token, so the code is wrapped in Fn::Join and each " is serialized as \".
    // All check substrings below appear unescaped (no quotes) in the resulting string.
    const code = JSON.stringify(asFn.Properties.FunctionCode);
    // issuer = facade origin (https://mcp.example.com); the Cognito domain is only in jwks_uri.
    expect(code).toContain('https://mcp.example.com');
    // Endpoints route to managed login.
    expect(code).toContain('oauth2/authorize');
    expect(code).toContain('oauth2/token');
    expect(code).toContain('oauth2/userInfo');
    // jwks_uri points to Cognito even though the issuer is the facade.
    expect(code).toContain('cognito-idp');
    expect(code).toContain('client_id_metadata_document_supported');
    expect(code).toContain('none');
    // The read and write scopes of both MCP servers are listed.
    for (const resource of [GATEWAY_RESOURCE, RUNTIME_RESOURCE]) {
      expect(code).toContain(`${resource}/rentals.read`);
      expect(code).toContain(`${resource}/rentals.write`);
    }
    expect(code).not.toContain('items.read');
  });

  it('authorization server function includes registration_endpoint when openDcr is true', () => {
    const templateDcr = Template.fromStack(build({ openDcr: true }).edge);
    const fns = resources(templateDcr, 'AWS::CloudFront::Function');
    const code = JSON.stringify(
      fns.find((fn) =>
        JSON.stringify(fn.Properties.FunctionCode).includes(
          'client_id_metadata_document_supported',
        ),
      )!.Properties.FunctionCode,
    );
    // The key appears as \"registration_endpoint\" in the double-escaped BODY.
    expect(code).toContain('registration_endpoint');
    expect(code).toContain('oauth2/register');
  });

  it('authorization server function omits registration_endpoint when openDcr is false', () => {
    const templateNoDcr = Template.fromStack(build({ openDcr: false }).edge);
    const fns = resources(templateNoDcr, 'AWS::CloudFront::Function');
    const code = JSON.stringify(
      fns.find((fn) =>
        JSON.stringify(fn.Properties.FunctionCode).includes(
          'client_id_metadata_document_supported',
        ),
      )!.Properties.FunctionCode,
    );
    expect(code).not.toContain('registration_endpoint');
  });

  it('creates A and AAAA aliases for the MCP host', () => {
    for (const type of ['A', 'AAAA']) {
      template.hasResourceProperties('AWS::Route53::RecordSet', {
        Name: 'mcp.example.com.',
        Type: type,
        HostedZoneId: 'Z0123456789EXAMPLE',
      });
    }
  });
});

describe('Edge (consent gate)', () => {
  const asServerCode = (template: Template) =>
    JSON.stringify(
      resources(template, 'AWS::CloudFront::Function').find((fn) =>
        JSON.stringify(fn.Properties.FunctionCode).includes(
          'client_id_metadata_document_supported',
        ),
      )!.Properties.FunctionCode,
    );

  it('deploys no gate and no consent table by default', () => {
    const stacks = build();
    const edge = Template.fromStack(stacks.edge);
    expect(resources(edge, 'AWS::Cognito::UserPoolClient')).toHaveLength(0);
    expect(resources(edge, 'AWS::Lambda::Function')).toHaveLength(0);
    expect(asServerCode(edge)).toContain('https://auth.example.com/oauth2/authorize');
    const identity = Template.fromStack(stacks.identity);
    identity.resourceCountIs('AWS::DynamoDB::Table', 0);
    const trigger = resources(identity, 'AWS::Lambda::Function').find(
      (fn) => fn.Properties.Handler === 'trigger.handler',
    )!;
    expect(JSON.stringify(trigger.Properties.Environment)).not.toContain('CONSENT_');
  });

  describe('with consentGate=true', () => {
    let stacks: SampleStacks;
    let template: Template;
    let config: DistributionConfig;

    beforeAll(() => {
      stacks = build({ consentGate: true, consentTtlDays: 90 });
      template = Template.fromStack(stacks.edge);
      config = resources(template, 'AWS::CloudFront::Distribution')[0]!.Properties
        .DistributionConfig as DistributionConfig;
    });

    const gateFunction = () =>
      resources(template, 'AWS::Lambda::Function').find(
        (fn) => fn.Properties.Handler === 'index.handler',
      )!;
    const gateStatements = () =>
      resources(template, 'AWS::IAM::Policy').flatMap(
        (policy) =>
          (policy.Properties.PolicyDocument as { Statement: Record<string, unknown>[] }).Statement,
      );

    it('names the gate as authorization endpoint and keeps the token endpoint at managed login', () => {
      const code = asServerCode(template);
      expect(code).toContain('https://mcp.example.com/consent/authorize');
      expect(code).not.toContain('https://auth.example.com/oauth2/authorize');
      expect(code).toContain('https://auth.example.com/oauth2/token');
    });

    it('routes /consent/* with all methods and no caching to the HTTP API with the secret header', () => {
      const behavior = config.CacheBehaviors.find((b) => b.PathPattern === '/consent/*')!;
      expect(behavior.ViewerProtocolPolicy).toBe('redirect-to-https');
      expect(behavior.AllowedMethods).toEqual(
        expect.arrayContaining(['GET', 'HEAD', 'POST', 'OPTIONS']),
      );
      const origin = config.Origins.find((o) => o.Id === behavior.TargetOriginId)!;
      expect(origin.OriginCustomHeaders?.[0]?.HeaderName).toBe('x-consent-gate-origin');
      expect(JSON.stringify(origin.OriginCustomHeaders?.[0]?.HeaderValue)).toContain(
        'resolve:secretsmanager',
      );
      expect(JSON.stringify(origin.DomainName)).toContain('ApiEndpoint');
      template.resourceCountIs('AWS::Lambda::Url', 0);
      template.resourceCountIs('AWS::CloudFront::OriginAccessControl', 0);
      template.hasResourceProperties('AWS::ApiGatewayV2::Stage', {
        StageName: '$default',
        AutoDeploy: true,
        DefaultRouteSettings: { ThrottlingRateLimit: 20, ThrottlingBurstLimit: 40 },
      });
    });

    it('invokes the function only through API Gateway, never with a public permission', () => {
      const permissions = resources(template, 'AWS::Lambda::Permission');
      expect(permissions.length).toBeGreaterThan(0);
      for (const permission of permissions) {
        expect(permission.Properties.Principal).toBe('apigateway.amazonaws.com');
        expect(permission.Properties).toHaveProperty('SourceArn');
      }
    });

    it("creates the gate's confidential app client with openid and email and the gate callback", () => {
      template.hasResourceProperties('AWS::Cognito::UserPoolClient', {
        ClientName: 'pre-consent-gate',
        GenerateSecret: true,
        AllowedOAuthFlows: ['code'],
        AllowedOAuthScopes: ['openid', 'email'],
        CallbackURLs: ['https://mcp.example.com/consent/callback'],
        SupportedIdentityProviders: ['COGNITO'],
      });
      template.resourceCountIs('AWS::Cognito::ManagedLoginBranding', 1);
    });

    it('gives the function DescribeUserPoolClient, four table actions and its secret, nothing more', () => {
      const actions = gateStatements().flatMap((s) => [s.Action].flat() as string[]);
      expect(actions.filter((a) => a.startsWith('cognito-idp:'))).toEqual([
        'cognito-idp:DescribeUserPoolClient',
      ]);
      expect(actions.filter((a) => a.startsWith('dynamodb:')).sort()).toEqual([
        'dynamodb:DeleteItem',
        'dynamodb:GetItem',
        'dynamodb:PutItem',
        'dynamodb:Query',
      ]);
      expect(actions.filter((a) => a.startsWith('secretsmanager:'))).toEqual(
        expect.arrayContaining(['secretsmanager:GetSecretValue']),
      );
    });

    it('passes managed login, origin, issuer, CIMD URLs, table, lifetime and secret to the function', () => {
      const env = (gateFunction().Properties.Environment as { Variables: Record<string, unknown> })
        .Variables;
      expect(env.LOGIN_BASE_URL).toBe('https://auth.example.com');
      expect(env.ORIGIN).toBe('https://mcp.example.com');
      expect(JSON.stringify(env.ISSUER)).toContain('cognito-idp.eu-central-1.amazonaws.com');
      expect(JSON.parse(env.CIMD_URLS as string)).toContain(
        'https://claude.ai/oauth/claude-code-client-metadata',
      );
      expect(env.CONSENT_TTL_DAYS).toBe('90');
      expect(env).toHaveProperty('CONSENT_TABLE');
      expect(env).toHaveProperty('ORIGIN_SECRET_ARN');
    });

    it('passes TRUSTED_REDIRECT_HOSTS as "[]" and EXTRA_REDIRECT_URIS as "[]" by default', () => {
      const env = (gateFunction().Properties.Environment as { Variables: Record<string, unknown> })
        .Variables;
      expect(env.TRUSTED_REDIRECT_HOSTS).toBe('[]');
      expect(env.EXTRA_REDIRECT_URIS).toBe('[]');
    });

    it('passes TRUSTED_REDIRECT_HOSTS from the trustedRedirectHosts context key', () => {
      const templateWithHosts = Template.fromStack(
        build({ consentGate: true, trustedRedirectHosts: ['app.example.com'] }).edge,
      );
      const fn = resources(templateWithHosts, 'AWS::Lambda::Function').find(
        (fn) => fn.Properties.Handler === 'index.handler',
      )!;
      const env = (fn.Properties.Environment as { Variables: Record<string, unknown> }).Variables;
      expect(JSON.parse(env.TRUSTED_REDIRECT_HOSTS as string)).toEqual(['app.example.com']);
      expect(env.EXTRA_REDIRECT_URIS).toBe('[]');
    });

    it('creates the consent table in the Identity stack with TTL on expiresAt', () => {
      const identity = Template.fromStack(stacks.identity);
      identity.hasResourceProperties('AWS::DynamoDB::Table', {
        KeySchema: [
          { AttributeName: 'pk', KeyType: 'HASH' },
          { AttributeName: 'sk', KeyType: 'RANGE' },
        ],
        BillingMode: 'PAY_PER_REQUEST',
        TimeToLiveSpecification: { AttributeName: 'expiresAt', Enabled: true },
      });
    });

    it('lets the trigger enforce consent with Query on the table only', () => {
      const identity = Template.fromStack(stacks.identity);
      const trigger = resources(identity, 'AWS::Lambda::Function').find(
        (fn) => fn.Properties.Handler === 'trigger.handler',
      )!;
      const env = (trigger.Properties.Environment as { Variables: Record<string, unknown> })
        .Variables;
      expect(env.CONSENT_MODE).toBe('enforce');
      expect(env).toHaveProperty('CONSENT_TABLE');
      expect(env.CONSENT_MESSAGE).toBe(
        'Consent required: sign in again from your MCP client through https://mcp.example.com',
      );
      const actions = resources(identity, 'AWS::IAM::Policy')
        .flatMap(
          (policy) =>
            (policy.Properties.PolicyDocument as { Statement: Record<string, unknown>[] })
              .Statement,
        )
        .flatMap((s) => [s.Action].flat() as string[])
        .filter((a) => a.startsWith('dynamodb:'));
      expect(actions).toEqual(['dynamodb:Query']);
    });
  });
});
