// Opt-in: the Claude connector by its published CIMD document, behind the consent gate.
import { join } from 'node:path';
import { Template } from 'aws-cdk-lib/assertions';
import { describe, expect, it } from 'vitest';
import { buildStacks } from '../lib/app';
import { CLAUDE_CONNECTOR_CIMD_URL, readConfig } from '../lib/config';
import { testApp } from './helpers';

const RUNTIME_FIXTURE = join(import.meta.dirname, 'fixtures', 'runtime-code');

function build(overrides: Record<string, unknown>) {
  const app = testApp(overrides);
  return buildStacks(app, readConfig(app), RUNTIME_FIXTURE);
}

function functionEnvironments(template: Template): Record<string, string>[] {
  return Object.values(
    template.findResources('AWS::Lambda::Function') as Record<
      string,
      { Properties: { Environment?: { Variables?: Record<string, string> } } }
    >,
  ).map((fn) => fn.Properties.Environment?.Variables ?? {});
}

describe('cimdClaudeConnector', () => {
  const gated = { consentGate: true, trustedRedirectHosts: 'claude.ai' };

  it('adds the connector document as the fifth URL of the CIMD policy', () => {
    const identity = Template.fromStack(build({ ...gated, cimdClaudeConnector: true }).identity);
    const policy = Object.values(
      identity.findResources('AWS::Cognito::CIMDPolicy') as Record<
        string,
        { Properties: { URLPatterns: string[] } }
      >,
    )[0]!;
    expect(policy.Properties.URLPatterns).toHaveLength(5);
    expect(policy.Properties.URLPatterns).toContain(CLAUDE_CONNECTOR_CIMD_URL);
  });

  it('leaves the policy at four URLs by default', () => {
    const identity = Template.fromStack(build(gated).identity);
    const policy = Object.values(
      identity.findResources('AWS::Cognito::CIMDPolicy') as Record<
        string,
        { Properties: { URLPatterns: string[] } }
      >,
    )[0]!;
    expect(policy.Properties.URLPatterns).not.toContain(CLAUDE_CONNECTOR_CIMD_URL);
    expect(policy.Properties.URLPatterns).toHaveLength(4);
  });

  it('lets the consent gate accept the document and trusts claude.ai in the gate and the guard', () => {
    const stacks = build({ ...gated, cimdClaudeConnector: true });
    const gate = functionEnvironments(Template.fromStack(stacks.edge)).find((env) => env.CIMD_URLS);
    expect(JSON.parse(gate!.CIMD_URLS!)).toContain(CLAUDE_CONNECTOR_CIMD_URL);
    const guard = functionEnvironments(Template.fromStack(stacks.identity)).filter(
      (env) => env.TRUSTED_REDIRECT_HOSTS,
    );
    expect(guard.length).toBeGreaterThan(0);
    for (const env of guard) {
      expect(JSON.parse(env.TRUSTED_REDIRECT_HOSTS!)).toContain('claude.ai');
    }
  });
});
