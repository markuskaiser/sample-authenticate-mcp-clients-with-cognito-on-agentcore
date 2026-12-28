import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  AUTH_SERVER_METADATA_KEY,
  CLAUDE_CALLBACK_URL,
  CLAUDE_CODE_CIMD_URL,
  CODEX_CIMD_URL,
  CONSENT_GATE_KEY,
  CONSENT_TTL_DAYS_KEY,
  GATEWAY_PATH,
  LOOPBACK_CALLBACK_URLS,
  OPEN_DCR_KEY,
  RUNTIME_PATH,
  SCOPE_DESCRIPTIONS,
  SCOPE_NAMES,
  TRUSTED_REDIRECT_HOSTS_KEY,
  readConfig,
  toStackPrefix,
} from '../lib/config';
import { testApp } from './helpers';

function configWith(overrides: Record<string, unknown>) {
  return readConfig(testApp(overrides));
}

afterEach(() => {
  vi.unstubAllEnvs();
});

describe('readConfig', () => {
  it('parses the example context and derives names and URLs', () => {
    expect(readConfig(testApp())).toEqual({
      account: '111111111111',
      region: 'eu-central-1',
      prefix: 'agentcore-auth',
      stackPrefix: 'AgentcoreAuth',
      domainName: 'mcp.example.com',
      origin: 'https://mcp.example.com',
      gatewayResourceUrl: 'https://mcp.example.com/mcp',
      runtimeResourceUrl: 'https://mcp.example.com/runtime/mcp',
      hostedZone: { id: 'Z0123456789EXAMPLE', name: 'example.com' },
      login: { kind: 'custom', domainName: 'auth.example.com' },
      loginBaseUrl: 'https://auth.example.com',
      openDcr: true,
      alarmEmail: undefined,
      authServerMetadata: 'facade',
      consentGate: false,
      consentTtlDays: undefined,
      trustedRedirectHosts: [],
      cimdClaudeConnector: false,
    });
  });

  it('derives the Cognito login URL from a domain prefix', () => {
    const config = configWith({
      authDomainName: undefined,
      cognitoDomainPrefix: 'my-sample-login',
    });
    expect(config.login).toEqual({ kind: 'prefix', prefix: 'my-sample-login' });
    expect(config.loginBaseUrl).toBe('https://my-sample-login.auth.eu-central-1.amazoncognito.com');
  });

  it('defaults the prefix and derives the stack prefix from it', () => {
    expect(configWith({ prefix: undefined }).stackPrefix).toBe('AgentcoreAuth');
    expect(configWith({ prefix: 'demo-mcp-2' }).stackPrefix).toBe('DemoMcp2');
    expect(toStackPrefix('agentcore-auth')).toBe('AgentcoreAuth');
  });

  it('exports the shared constants', () => {
    expect(SCOPE_NAMES).toEqual(['rentals.read', 'rentals.write']);
    expect(SCOPE_DESCRIPTIONS).toEqual({
      'rentals.read': 'View your rentals and profile',
      'rentals.write': 'Rent and return unicorns',
    });
    expect(CLAUDE_CALLBACK_URL).toBe('https://claude.ai/api/mcp/auth_callback');
    expect(LOOPBACK_CALLBACK_URLS).toEqual([
      'http://localhost/oauth/callback',
      'http://127.0.0.1/oauth/callback',
    ]);
    expect([GATEWAY_PATH, RUNTIME_PATH]).toEqual(['/mcp', '/runtime/mcp']);
    expect(CODEX_CIMD_URL).toBe('https://chatgpt.com/oauth/codex/client.json');
    expect(CLAUDE_CODE_CIMD_URL).toBe('https://claude.ai/oauth/claude-code-client-metadata');
  });

  it.each(['region', 'domainName', 'hostedZoneId', 'hostedZoneName'])(
    'throws a message naming the missing key %s',
    (key) => {
      expect(() => configWith({ [key]: undefined })).toThrow(`Context ${key} is required`);
    },
  );

  it('names both auth domain keys when neither is set', () => {
    expect(() => configWith({ authDomainName: undefined })).toThrow(
      /authDomainName.*cognitoDomainPrefix.*neither/,
    );
  });

  it('names both auth domain keys when both are set', () => {
    expect(() => configWith({ cognitoDomainPrefix: 'my-sample-login' })).toThrow(
      /authDomainName.*cognitoDomainPrefix.*both/,
    );
  });

  it('falls back to CDK_DEFAULT_ACCOUNT and names the account key without it', () => {
    vi.stubEnv('CDK_DEFAULT_ACCOUNT', '222222222222');
    expect(configWith({ account: undefined }).account).toBe('222222222222');
    vi.stubEnv('CDK_DEFAULT_ACCOUNT', '');
    expect(() => configWith({ account: undefined })).toThrow(
      'Context account is required when CDK_DEFAULT_ACCOUNT is not set',
    );
  });

  it.each([
    ['domainName', 'mcp.example.org', 'Context domainName must be'],
    ['domainName', 'MCP.example.com', 'Context domainName must be'],
    ['authDomainName', 'auth.example.org', 'Context authDomainName must be'],
    ['authDomainName', 'mcp.example.com', 'Context authDomainName must be'],
    ['prefix', 'Bad_Prefix', 'Context prefix must be'],
    ['prefix', 'my-aws-sample', 'Context prefix must be'],
    ['region', 'europe', 'Context region must be'],
    ['account', '12345', 'Context account must be'],
    ['hostedZoneId', 'not-a-zone', 'Context hostedZoneId must be'],
  ])('rejects %s = %j', (key, value, message) => {
    expect(() => configWith({ [key]: value })).toThrow(message);
  });

  it('rejects a Cognito domain prefix with a reserved word', () => {
    expect(() =>
      configWith({ authDomainName: undefined, cognitoDomainPrefix: 'my-cognito-login' }),
    ).toThrow('Context cognitoDomainPrefix must be');
  });

  describe(`${OPEN_DCR_KEY} context key`, () => {
    it('defaults to true when unset', () => {
      expect(configWith({ openDcr: undefined }).openDcr).toBe(true);
    });

    it('accepts boolean true and false', () => {
      expect(configWith({ openDcr: true }).openDcr).toBe(true);
      expect(configWith({ openDcr: false }).openDcr).toBe(false);
    });

    it('accepts string "true" and "false"', () => {
      expect(configWith({ openDcr: 'true' }).openDcr).toBe(true);
      expect(configWith({ openDcr: 'false' }).openDcr).toBe(false);
    });

    it('rejects other values', () => {
      expect(() => configWith({ openDcr: 'yes' })).toThrow('Context openDcr must be');
      expect(() => configWith({ openDcr: 1 })).toThrow('Context openDcr must be');
    });
  });

  describe('alarmEmail context key', () => {
    it('defaults to undefined when unset', () => {
      expect(configWith({ alarmEmail: undefined }).alarmEmail).toBeUndefined();
    });

    it('accepts a valid e-mail address', () => {
      expect(configWith({ alarmEmail: 'ops@example.com' }).alarmEmail).toBe('ops@example.com');
    });

    it('rejects an invalid e-mail address', () => {
      expect(() => configWith({ alarmEmail: 'not-an-email' })).toThrow(
        'Context alarmEmail must be',
      );
      expect(() => configWith({ alarmEmail: '@nodomain' })).toThrow('Context alarmEmail must be');
    });
  });

  describe(`${AUTH_SERVER_METADATA_KEY} context key`, () => {
    it('defaults to facade when unset', () => {
      expect(configWith({ authServerMetadata: undefined }).authServerMetadata).toBe('facade');
    });

    it('accepts facade and cognito', () => {
      expect(configWith({ authServerMetadata: 'facade' }).authServerMetadata).toBe('facade');
      expect(configWith({ authServerMetadata: 'cognito' }).authServerMetadata).toBe('cognito');
    });

    it('rejects other values', () => {
      expect(() => configWith({ authServerMetadata: 'both' })).toThrow(
        'Context authServerMetadata must be',
      );
      expect(() => configWith({ authServerMetadata: true })).toThrow(
        'Context authServerMetadata must be',
      );
    });
  });

  describe(`${CONSENT_GATE_KEY} context key`, () => {
    it('defaults to false when unset', () => {
      expect(configWith({ consentGate: undefined }).consentGate).toBe(false);
    });

    it('accepts booleans and their string forms', () => {
      expect(configWith({ consentGate: true }).consentGate).toBe(true);
      expect(configWith({ consentGate: 'true' }).consentGate).toBe(true);
      expect(configWith({ consentGate: false }).consentGate).toBe(false);
      expect(configWith({ consentGate: 'false' }).consentGate).toBe(false);
    });

    it('rejects other values', () => {
      expect(() => configWith({ consentGate: 'yes' })).toThrow('Context consentGate must be');
    });

    it('rejects true together with authServerMetadata=cognito', () => {
      expect(() => configWith({ consentGate: true, authServerMetadata: 'cognito' })).toThrow(
        'Context consentGate must be false when authServerMetadata is cognito',
      );
    });
  });

  describe(`${CONSENT_TTL_DAYS_KEY} context key`, () => {
    it('is undefined when unset, meaning no expiry', () => {
      expect(configWith({ consentGate: true }).consentTtlDays).toBeUndefined();
    });

    it('accepts whole days as number or string', () => {
      expect(configWith({ consentGate: true, consentTtlDays: 90 }).consentTtlDays).toBe(90);
      expect(configWith({ consentGate: true, consentTtlDays: '30' }).consentTtlDays).toBe(30);
    });

    it('rejects zero, fractions, negative and non-numeric values', () => {
      for (const value of [0, 1.5, -3, '7d', 3651]) {
        expect(() => configWith({ consentGate: true, consentTtlDays: value })).toThrow(
          'Context consentTtlDays must be',
        );
      }
    });

    it('rejects a lifetime without consentGate', () => {
      expect(() => configWith({ consentTtlDays: 90 })).toThrow(
        'Context consentTtlDays must be unset unless consentGate is true',
      );
    });
  });

  describe(`${TRUSTED_REDIRECT_HOSTS_KEY} context key`, () => {
    it('is empty when unset', () => {
      expect(configWith({}).trustedRedirectHosts).toEqual([]);
    });

    it('accepts an array or a comma-separated string, and removes duplicates', () => {
      expect(
        configWith({ trustedRedirectHosts: ['app.example.com', 'admin.example.com:8443'] })
          .trustedRedirectHosts,
      ).toEqual(['app.example.com', 'admin.example.com:8443']);
      expect(
        configWith({ trustedRedirectHosts: 'app.example.com, app.example.com,b.example.org' })
          .trustedRedirectHosts,
      ).toEqual(['app.example.com', 'b.example.org']);
    });

    it('works without the consent gate', () => {
      expect(
        configWith({ consentGate: false, trustedRedirectHosts: ['app.example.com'] })
          .trustedRedirectHosts,
      ).toEqual(['app.example.com']);
    });

    it('rejects schemes, paths, wildcards, uppercase, IP addresses, loopback and bad ports', () => {
      for (const value of [
        ['https://app.example.com'],
        ['app.example.com/cb'],
        ['*.example.com'],
        ['App.example.com'],
        ['192.0.2.10'],
        ['localhost'],
        ['app.example.com:0'],
        ['app.example.com:70000'],
        ['app.example.com:443'],
        ['app.example.com:8443:1'],
        [''],
        [42],
        42,
      ]) {
        expect(() => configWith({ trustedRedirectHosts: value }), JSON.stringify(value)).toThrow(
          'Context trustedRedirectHosts must be',
        );
      }
    });
  });

  describe('cimdClaudeConnector context key', () => {
    const gated = { consentGate: true, trustedRedirectHosts: 'claude.ai' };

    it('defaults to false', () => {
      expect(configWith({}).cimdClaudeConnector).toBe(false);
    });

    it('accepts true behind the consent gate with claude.ai as a trusted redirect host', () => {
      expect(configWith({ ...gated, cimdClaudeConnector: true }).cimdClaudeConnector).toBe(true);
      expect(configWith({ ...gated, cimdClaudeConnector: 'true' }).cimdClaudeConnector).toBe(true);
    });

    it('refuses true without the consent gate or without claude.ai as a trusted host', () => {
      const expected =
        'Context cimdClaudeConnector must be false unless consentGate is true and trustedRedirectHosts lists claude.ai';
      expect(() =>
        configWith({ cimdClaudeConnector: true, trustedRedirectHosts: 'claude.ai' }),
      ).toThrow(expected);
      expect(() => configWith({ cimdClaudeConnector: true, consentGate: true })).toThrow(expected);
    });

    it('rejects other values', () => {
      expect(() => configWith({ ...gated, cimdClaudeConnector: 'yes' })).toThrow(
        'Context cimdClaudeConnector must be true or false',
      );
    });
  });
});
