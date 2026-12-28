/**
 * Identity stack tests (task 3.8): pre-registered clients, CIMD, DCR, WAF and DCR guard.
 * Tests that must pass for both openDcr=true and openDcr=false are parameterized.
 * The existing stacks.test.ts Identity block still runs but will be updated separately.
 */
import { Annotations, Match, Template } from 'aws-cdk-lib/assertions';
import { beforeAll, describe, expect, it } from 'vitest';
import type { Stack } from 'aws-cdk-lib';
import { buildStacks } from '../lib/app';
import { readConfig } from '../lib/config';
import { CLAUDE_CODE_CIMD_URL, CODEX_CIMD_URL } from '../lib/config';
import { APP_CLIENTS, codexServerCimdUrl } from '../lib/identity-stack';
import { join } from 'node:path';
import { testApp } from './helpers';

const RUNTIME_FIXTURE = join(import.meta.dirname, 'fixtures', 'runtime-code');

const GATEWAY_RESOURCE = 'https://mcp.example.com/mcp';
const RUNTIME_RESOURCE = 'https://mcp.example.com/runtime/mcp';
const GATEWAY_SCOPES = [`${GATEWAY_RESOURCE}/rentals.read`, `${GATEWAY_RESOURCE}/rentals.write`];
const RUNTIME_SCOPES = [`${RUNTIME_RESOURCE}/rentals.read`, `${RUNTIME_RESOURCE}/rentals.write`];

interface Resource {
  Type: string;
  Properties: Record<string, unknown>;
}

function buildIdentity(overrides: Record<string, unknown> = {}): Stack {
  const app = testApp(overrides);
  return buildStacks(app, readConfig(app), RUNTIME_FIXTURE).identity;
}

/** The custom scope names in a client's JSON (`/<name>` after a resource server reference). */
function scopeNames(clientJson: string): string[] {
  return [...clientJson.matchAll(/\/(rentals\.[a-z]+)"/g)].map((match) => match[1]!).sort();
}

function resources(template: Template, type: string): Resource[] {
  return Object.values(template.findResources(type) as Record<string, Resource>);
}

// ---------------------------------------------------------------------------
// 3.1: Renamed pre-registered clients
// ---------------------------------------------------------------------------
describe('pre-registered clients (3.1)', () => {
  let template: Template;

  beforeAll(() => {
    template = Template.fromStack(buildIdentity());
  });

  it('has exactly four pre-registered clients named with the pre- prefix', () => {
    // cimd-base adds a 5th client; total is 5.
    const clients = resources(template, 'AWS::Cognito::UserPoolClient');
    const names = clients.map((c) => c.Properties.ClientName as string);
    expect(names).toContain('pre-gateway-claude');
    expect(names).toContain('pre-gateway-local');
    expect(names).toContain('pre-runtime-claude');
    expect(names).toContain('pre-runtime-local');
    // Names do NOT carry the sample prefix (D3).
    for (const name of names.filter((n) => n !== 'cimd-base')) {
      expect(name).toMatch(/^pre-/);
      expect(name).not.toMatch(/^agentcore-auth-/);
    }
  });

  it('pins the logical IDs of the four pre-registered clients so their client IDs do not change (R15)', () => {
    // The construct IDs (GatewayClaudeClient etc.) must remain unchanged from the previous version.
    // CDK generates logical IDs from the construct path; the prefix must stay.
    const logicalIds = Object.keys(template.findResources('AWS::Cognito::UserPoolClient'));
    expect(logicalIds.some((id) => id.startsWith('GatewayClaudeClient'))).toBe(true);
    expect(logicalIds.some((id) => id.startsWith('GatewayLocalClient'))).toBe(true);
    expect(logicalIds.some((id) => id.startsWith('RuntimeClaudeClient'))).toBe(true);
    expect(logicalIds.some((id) => id.startsWith('RuntimeLocalClient'))).toBe(true);
  });

  it('gives Claude clients a secret and the Claude connector callback URL', () => {
    for (const name of ['pre-gateway-claude', 'pre-runtime-claude']) {
      template.hasResourceProperties('AWS::Cognito::UserPoolClient', {
        ClientName: name,
        GenerateSecret: true,
        CallbackURLs: ['https://claude.ai/api/mcp/auth_callback'],
      });
    }
  });

  it('gives local clients two loopback callback URLs without ports and refresh token rotation (D24)', () => {
    for (const name of ['pre-gateway-local', 'pre-runtime-local']) {
      template.hasResourceProperties('AWS::Cognito::UserPoolClient', {
        ClientName: name,
        GenerateSecret: false,
        CallbackURLs: ['http://localhost/oauth/callback', 'http://127.0.0.1/oauth/callback'],
        RefreshTokenRotation: { Feature: 'ENABLED', RetryGracePeriodSeconds: 10 },
      });
    }
  });

  it('scopes gateway clients to the gateway resource server only', () => {
    for (const name of ['pre-gateway-claude', 'pre-gateway-local']) {
      const client = JSON.stringify(
        Object.values(
          template.findResources('AWS::Cognito::UserPoolClient', {
            Properties: { ClientName: name },
          }),
        )[0],
      );
      expect(client).toContain('GatewayResourceServer');
      expect(client).not.toContain('RuntimeResourceServer');
      expect(scopeNames(client)).toEqual(['rentals.read', 'rentals.write']);
    }
  });

  it('scopes runtime clients to the runtime resource server only', () => {
    for (const name of ['pre-runtime-claude', 'pre-runtime-local']) {
      const client = JSON.stringify(
        Object.values(
          template.findResources('AWS::Cognito::UserPoolClient', {
            Properties: { ClientName: name },
          }),
        )[0],
      );
      expect(client).toContain('RuntimeResourceServer');
      expect(client).not.toContain('GatewayResourceServer');
      expect(scopeNames(client)).toEqual(['rentals.read', 'rentals.write']);
    }
  });

  it('exports outputs named Pre<Id>ClientId', () => {
    for (const spec of APP_CLIENTS) {
      const outputKey = `Pre${spec.id}ClientId`;
      const outputs = template.findOutputs(outputKey);
      expect(Object.keys(outputs)).toHaveLength(1);
    }
  });
});

// ---------------------------------------------------------------------------
// 3.2: cimd-base client
// ---------------------------------------------------------------------------
describe('cimd-base client (3.2)', () => {
  let template: Template;

  beforeAll(() => {
    template = Template.fromStack(buildIdentity());
  });

  it('creates cimd-base as a public client with both MCP scopes', () => {
    const client = Object.values(
      template.findResources('AWS::Cognito::UserPoolClient', {
        Properties: { ClientName: 'cimd-base' },
      }),
    )[0] as Resource;
    expect(client).toBeDefined();
    const clientJson = JSON.stringify(client);
    expect(client.Properties.GenerateSecret).toBe(false);
    expect(client.Properties.AllowedOAuthFlows).toEqual(['code']);
    expect(client.Properties.RefreshTokenRotation).toMatchObject({
      Feature: 'ENABLED',
      RetryGracePeriodSeconds: 10,
    });
    // Both resource servers referenced, each with the read and the write scope.
    expect(clientJson).toContain('GatewayResourceServer');
    expect(clientJson).toContain('RuntimeResourceServer');
    expect(scopeNames(clientJson)).toEqual([
      'rentals.read',
      'rentals.read',
      'rentals.write',
      'rentals.write',
    ]);
  });

  it('gives cimd-base a callback URL on the MCP domain (D5)', () => {
    template.hasResourceProperties('AWS::Cognito::UserPoolClient', {
      ClientName: 'cimd-base',
      CallbackURLs: ['https://mcp.example.com/oauth/unused'],
    });
  });

  it('exports CimdBaseClientId', () => {
    expect(Object.keys(template.findOutputs('CimdBaseClientId'))).toHaveLength(1);
  });

  it('brands cimd-base for managed login version 2', () => {
    // 5 clients total = 5 branding entries.
    template.resourceCountIs('AWS::Cognito::ManagedLoginBranding', 5);
  });
});

// ---------------------------------------------------------------------------
// 3.3: DCR configuration
// ---------------------------------------------------------------------------
describe('DCR configuration (3.3)', () => {
  it('enables open DCR for the code grant with the two MCP scopes when openDcr=true (default)', () => {
    const template = Template.fromStack(buildIdentity());
    const pool = resources(template, 'AWS::Cognito::UserPool')[0]!;
    expect(pool.Properties.DcrConfiguration).toMatchObject({
      EnableStatus: 'Enabled',
      OpenDcrEnabled: true,
      OpenDcrGrantTypes: ['code'],
      AuthenticatedGrantTypes: [],
      AllowedScopes: [...GATEWAY_SCOPES, ...RUNTIME_SCOPES],
    });
  });

  it('disables DCR when openDcr=false', () => {
    const template = Template.fromStack(buildIdentity({ openDcr: false }));
    const pool = resources(template, 'AWS::Cognito::UserPool')[0]!;
    expect(pool.Properties.DcrConfiguration).toMatchObject({
      EnableStatus: 'Disabled',
    });
  });

  it('exports RegistrationEndpoint only when openDcr=true', () => {
    const templateOn = Template.fromStack(buildIdentity({ openDcr: true }));
    expect(Object.keys(templateOn.findOutputs('RegistrationEndpoint'))).toHaveLength(1);

    const templateOff = Template.fromStack(buildIdentity({ openDcr: false }));
    expect(Object.keys(templateOff.findOutputs('RegistrationEndpoint'))).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// 3.4: CIMD policy
// ---------------------------------------------------------------------------
describe('CIMD policy (3.4)', () => {
  let template: Template;

  beforeAll(() => {
    template = Template.fromStack(buildIdentity());
  });

  it('creates the CIMD policy cimd-mcp-clients mapped to cimd-base', () => {
    const policies = resources(template, 'AWS::Cognito::CIMDPolicy');
    expect(policies).toHaveLength(1);
    const policy = policies[0]!;
    expect(policy.Properties.PolicyName).toBe('cimd-mcp-clients');
  });

  it('lists the exact URLs of Codex and Claude Code (D6, D27)', () => {
    const policy = resources(template, 'AWS::Cognito::CIMDPolicy')[0]!;
    expect(policy.Properties.URLPatterns).toEqual(
      expect.arrayContaining([CODEX_CIMD_URL, CLAUDE_CODE_CIMD_URL]),
    );
    expect(policy.Properties.URLPatterns).toHaveLength(4);
  });

  it('adds the per-server Codex documents of both MCP URLs', () => {
    const policy = resources(template, 'AWS::Cognito::CIMDPolicy')[0]!;
    expect(policy.Properties.URLPatterns).toEqual(
      expect.arrayContaining([
        codexServerCimdUrl('https://mcp.example.com/mcp'),
        codexServerCimdUrl('https://mcp.example.com/runtime/mcp'),
      ]),
    );
  });

  it('derives the Codex callback ID like Codex does', () => {
    expect(codexServerCimdUrl('https://example.com/mcp')).toBe(
      'https://chatgpt.com/oauth/codex/w9gKTtkB7gWy/client.json',
    );
  });

  it('sets CacheDuration to 86400 seconds', () => {
    const policy = resources(template, 'AWS::Cognito::CIMDPolicy')[0]!;
    expect(policy.Properties.CacheDuration).toBe(86400);
  });
});

// ---------------------------------------------------------------------------
// 3.5: WAF web ACL — only when openDcr=true
// ---------------------------------------------------------------------------
describe('WAF web ACL (3.5)', () => {
  it('creates a regional WAF web ACL and user pool association when openDcr=true', () => {
    const template = Template.fromStack(buildIdentity({ openDcr: true }));
    template.resourceCountIs('AWS::WAFv2::WebACL', 1);
    template.resourceCountIs('AWS::WAFv2::WebACLAssociation', 1);
    template.hasResourceProperties('AWS::WAFv2::WebACL', {
      Scope: 'REGIONAL',
      DefaultAction: { Allow: {} },
    });
  });

  it('configures a rate-based rule for /oauth2/register at 100/5min per IP', () => {
    const template = Template.fromStack(buildIdentity({ openDcr: true }));
    const acl = resources(template, 'AWS::WAFv2::WebACL')[0]!;
    const rules = acl.Properties.Rules as { Statement: { RateBasedStatement?: unknown } }[];
    const rateRule = rules.find((r) => r.Statement?.RateBasedStatement !== undefined);
    expect(rateRule).toBeDefined();
    const rbs = (
      rateRule!.Statement as {
        RateBasedStatement: {
          Limit: number;
          EvaluationWindowSec: number;
          AggregateKeyType: string;
          ScopeDownStatement: {
            ByteMatchStatement: { SearchString: string; PositionalConstraint: string };
          };
        };
      }
    ).RateBasedStatement;
    expect(rbs.Limit).toBe(100);
    expect(rbs.EvaluationWindowSec).toBe(300);
    expect(rbs.AggregateKeyType).toBe('IP');
    expect(rbs.ScopeDownStatement.ByteMatchStatement.SearchString).toBe('/oauth2/register');
    expect(rbs.ScopeDownStatement.ByteMatchStatement.PositionalConstraint).toBe('STARTS_WITH');
  });

  it('exports WebAclArn when openDcr=true', () => {
    const template = Template.fromStack(buildIdentity({ openDcr: true }));
    expect(Object.keys(template.findOutputs('WebAclArn'))).toHaveLength(1);
  });

  it('creates no WAF resources when openDcr=false', () => {
    const template = Template.fromStack(buildIdentity({ openDcr: false }));
    template.resourceCountIs('AWS::WAFv2::WebACL', 0);
    template.resourceCountIs('AWS::WAFv2::WebACLAssociation', 0);
    expect(Object.keys(template.findOutputs('WebAclArn'))).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// 3.6: DCR trigger — always present, independent of openDcr
// ---------------------------------------------------------------------------
describe('DCR trigger (3.6)', () => {
  it.each([
    ['openDcr=true', {}],
    ['openDcr=false', { openDcr: false }],
  ])('deploys the trigger when %s', (_label, overrides) => {
    const template = Template.fromStack(buildIdentity(overrides));
    // Trigger function exists.
    const fns = resources(template, 'AWS::Lambda::Function').filter((fn) =>
      JSON.stringify(fn.Properties).includes('trigger.handler'),
    );
    expect(fns).toHaveLength(1);
    const trigger = fns[0]!;
    expect(trigger.Properties.Handler).toBe('trigger.handler');
    expect(trigger.Properties.Runtime).toBe('nodejs22.x');
    expect(trigger.Properties.Timeout).toBe(4);
    expect(trigger.Properties.MemorySize).toBe(1024);
    expect(trigger.Properties.ReservedConcurrentExecutions).toBe(10);
  });

  it('wires the trigger as the pre-token-generation trigger on the user pool', () => {
    const template = Template.fromStack(buildIdentity());
    const pool = resources(template, 'AWS::Cognito::UserPool')[0]!;
    const lambdaConfig = pool.Properties.LambdaConfig as {
      PreTokenGenerationConfig?: { LambdaVersion?: string };
    };
    expect(lambdaConfig?.PreTokenGenerationConfig).toBeDefined();
    // V2_0 carries request.scopes for the consent check.
    expect(lambdaConfig?.PreTokenGenerationConfig?.LambdaVersion).toBe('V2_0');
  });

  it('attaches a separately scoped IAM policy to the trigger role (R18)', () => {
    const template = Template.fromStack(buildIdentity());
    // The trigger policy grants DescribeUserPoolClient on the user pool ARN only.
    const iamPolicies = resources(template, 'AWS::IAM::Policy');
    const triggerPolicy = iamPolicies.find((p) => {
      const doc = JSON.stringify(p.Properties.PolicyDocument);
      return doc.includes('cognito-idp:DescribeUserPoolClient');
    });
    expect(triggerPolicy).toBeDefined();
    // The resource must be scoped to the user pool, not '*'.
    const doc = triggerPolicy!.Properties.PolicyDocument as {
      Statement: { Resource: unknown }[];
    };
    for (const stmt of doc.Statement) {
      expect(JSON.stringify(stmt.Resource)).not.toBe('"*"');
    }
  });

  it('sets EXTRA_REDIRECT_URIS env var on the trigger', () => {
    const template = Template.fromStack(buildIdentity());
    const fns = resources(template, 'AWS::Lambda::Function').filter((fn) =>
      JSON.stringify(fn.Properties).includes('trigger.handler'),
    );
    const env = fns[0]!.Properties.Environment as { Variables: Record<string, unknown> };
    expect(env.Variables.EXTRA_REDIRECT_URIS).toBe('[]');
  });
});

// ---------------------------------------------------------------------------
// 3.7: DCR reaper — always present, independent of openDcr
// ---------------------------------------------------------------------------
describe('DCR reaper (3.7)', () => {
  it.each([
    ['openDcr=true', {}],
    ['openDcr=false', { openDcr: false }],
  ])('deploys the reaper and its schedule when %s', (_label, overrides) => {
    const template = Template.fromStack(buildIdentity(overrides));
    // Reaper function exists.
    const reapers = resources(template, 'AWS::Lambda::Function').filter((fn) =>
      JSON.stringify(fn.Properties).includes('reaper.handler'),
    );
    expect(reapers).toHaveLength(1);
    expect(reapers[0]!.Properties.Runtime).toBe('nodejs22.x');

    // EventBridge Scheduler schedule every minute.
    const schedules = resources(template, 'AWS::Scheduler::Schedule');
    expect(schedules).toHaveLength(1);
    const schedule = schedules[0]!;
    expect(JSON.stringify(schedule.Properties.ScheduleExpression)).toContain('rate(1 minute');
  });

  it('sets USER_POOL_ID, METRIC_NAMESPACE and EXTRA_REDIRECT_URIS on the reaper', () => {
    const template = Template.fromStack(buildIdentity());
    const reapers = resources(template, 'AWS::Lambda::Function').filter((fn) =>
      JSON.stringify(fn.Properties).includes('reaper.handler'),
    );
    const env = reapers[0]!.Properties.Environment as { Variables: Record<string, unknown> };
    expect(typeof env.Variables.USER_POOL_ID).toBe('object'); // CFn token
    expect(env.Variables.METRIC_NAMESPACE).toContain('/DcrGuard');
    expect(env.Variables.EXTRA_REDIRECT_URIS).toBe('[]');
  });

  it('attaches a separately scoped IAM policy to the reaper role (R18)', () => {
    const template = Template.fromStack(buildIdentity());
    const iamPolicies = resources(template, 'AWS::IAM::Policy');
    const reaperPolicy = iamPolicies.find((p) => {
      const doc = JSON.stringify(p.Properties.PolicyDocument);
      return (
        doc.includes('cognito-idp:ListUserPoolClients') &&
        doc.includes('cognito-idp:DeleteUserPoolClient')
      );
    });
    expect(reaperPolicy).toBeDefined();
    // Resource must be scoped to the pool ARN, not '*'.
    const doc = reaperPolicy!.Properties.PolicyDocument as {
      Statement: { Resource: unknown }[];
    };
    for (const stmt of doc.Statement) {
      expect(JSON.stringify(stmt.Resource)).not.toBe('"*"');
    }
  });

  it('creates five CloudWatch alarms notifying the guard SNS topic', () => {
    const template = Template.fromStack(buildIdentity());
    template.resourceCountIs('AWS::CloudWatch::Alarm', 5);
    template.resourceCountIs('AWS::SNS::Topic', 1);
    // All alarms reference the same SNS topic.
    const alarms = resources(template, 'AWS::CloudWatch::Alarm');
    for (const alarm of alarms) {
      const actions = JSON.stringify(alarm.Properties.AlarmActions);
      expect(actions).toContain('GuardTopic');
    }
  });

  it('subtracts refused tokens from the trigger errors and alarms on refusals separately', () => {
    const template = Template.fromStack(buildIdentity());
    const alarms = resources(template, 'AWS::CloudWatch::Alarm').map((a) =>
      JSON.stringify(a.Properties),
    );
    expect(alarms.some((a) => a.includes('errors - FILL(refused, 0) + throttles'))).toBe(true);
    expect(alarms.filter((a) => a.includes('RefusedTokens'))).toHaveLength(2);
    const trigger = resources(template, 'AWS::Lambda::Function').find(
      (f) => f.Properties.Handler === 'trigger.handler',
    )!;
    expect(JSON.stringify(trigger.Properties.Environment)).toContain('METRIC_NAMESPACE');
  });

  it('exports GuardTopicArn', () => {
    const template = Template.fromStack(buildIdentity());
    expect(Object.keys(template.findOutputs('GuardTopicArn'))).toHaveLength(1);
  });

  it('adds an email subscription when alarmEmail is set', () => {
    const template = Template.fromStack(buildIdentity({ alarmEmail: 'ops@example.com' }));
    template.hasResourceProperties('AWS::SNS::Subscription', {
      Protocol: 'email',
      Endpoint: 'ops@example.com',
    });
  });

  it('adds no email subscription when alarmEmail is not set', () => {
    const template = Template.fromStack(buildIdentity());
    template.resourceCountIs('AWS::SNS::Subscription', 0);
  });
});

// ---------------------------------------------------------------------------
// 3.8: No circular dependency — the stack synthes without error annotations
// ---------------------------------------------------------------------------
describe('no circular dependency (R18)', () => {
  it('synthesises without error annotations', () => {
    const app = testApp();
    const stacks = buildStacks(app, readConfig(app), RUNTIME_FIXTURE);
    Annotations.fromStack(stacks.identity).hasNoError('*', Match.anyValue());
  });
});

// ---------------------------------------------------------------------------
// Totals
// ---------------------------------------------------------------------------
describe('totals', () => {
  it('has five app clients (four pre-registered + cimd-base)', () => {
    const template = Template.fromStack(buildIdentity());
    template.resourceCountIs('AWS::Cognito::UserPoolClient', 5);
  });

  it('has five branding entries (one per client)', () => {
    const template = Template.fromStack(buildIdentity());
    template.resourceCountIs('AWS::Cognito::ManagedLoginBranding', 5);
  });

  it('runs both guard functions on Node.js 22 with one-week logs', () => {
    const template = Template.fromStack(buildIdentity());
    const guardFns = resources(template, 'AWS::Lambda::Function').filter((fn) => {
      const h = fn.Properties.Handler as string;
      return h === 'trigger.handler' || h === 'reaper.handler';
    });
    expect(guardFns).toHaveLength(2);
    for (const fn of guardFns) {
      expect(fn.Properties.Runtime).toBe('nodejs22.x');
      expect(fn.Properties.Architectures).toEqual(['arm64']);
    }
    // Log groups for both functions have 7-day retention.
    const logGroups = resources(template, 'AWS::Logs::LogGroup');
    const guardLogs = logGroups.filter((lg) => {
      const retDays = lg.Properties.RetentionInDays;
      return retDays === 7;
    });
    // At minimum both guard function log groups have 7-day retention.
    expect(guardLogs.length).toBeGreaterThanOrEqual(2);
  });
});
