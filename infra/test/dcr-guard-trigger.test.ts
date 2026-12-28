import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { consentSortKey, createHandler } from '../lambda/dcr-guard/trigger.mjs';

/** Minimal Cognito pre-token-generation event shape. */
function makeEvent(clientId: string, triggerSource = 'TokenGeneration_HostedAuth') {
  return {
    version: '1',
    triggerSource,
    region: 'us-east-1',
    userPoolId: 'us-east-1_POOL',
    userName: 'testuser',
    callerContext: { awsSdkVersion: '3.x', clientId },
    request: { userAttributes: {} },
    response: {},
  };
}

/** Fake describeClient that returns loopback callback URLs by default. */
function makeDescribe(callbackUrls = ['http://localhost/callback']) {
  return vi.fn().mockResolvedValue({ CallbackURLs: callbackUrls });
}

describe('DCR guard trigger', () => {
  let log: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    log = vi.fn();
    vi.stubEnv('EXTRA_REDIRECT_URIS', '[]');
  });

  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('passes a non-dcr_ client through immediately without calling describe', async () => {
    const describeClient = makeDescribe();
    const handler = createHandler({ describeClient, log });
    const ev = makeEvent('pre-gateway-local');
    const result: unknown = await handler(ev);
    expect(result).toBe(ev);
    expect(describeClient).not.toHaveBeenCalled();
  });

  it('passes a dcr_ client whose callback URL is on the allowlist', async () => {
    const describeClient = makeDescribe(['http://localhost/cb']);
    const handler = createHandler({ describeClient, log });
    const ev = makeEvent('dcr_abc123');
    await expect(handler(ev)).resolves.toBe(ev);
  });

  it.each([
    'TokenGeneration_HostedAuth',
    'TokenGeneration_Authentication',
    'TokenGeneration_RefreshTokens',
    'TokenGeneration_NewPasswordChallenge',
  ])(
    'refuses a dcr_ client with a hosted callback for trigger source %s',
    async (triggerSource) => {
      const describeClient = makeDescribe(['https://evil.example/callback']);
      const handler = createHandler({ describeClient, log });
      await expect(handler(makeEvent('dcr_abc123', triggerSource))).rejects.toThrow(
        'Client not allowed',
      );
    },
  );

  it('refuses when any callback URL is disallowed (mixed list)', async () => {
    const describeClient = makeDescribe(['http://localhost/cb', 'https://evil.example/callback']);
    const handler = createHandler({ describeClient, log });
    await expect(handler(makeEvent('dcr_mixed'))).rejects.toThrow('Client not allowed');
  });

  it('fails closed when describe throws (service error)', async () => {
    const describeClient = vi.fn().mockRejectedValue(new Error('ResourceNotFoundException'));
    const handler = createHandler({ describeClient, log });
    await expect(handler(makeEvent('dcr_abc123'))).rejects.toThrow('Client not allowed');
  });

  it('fails closed when describe throws (network timeout)', async () => {
    const describeClient = vi.fn().mockRejectedValue(new Error('TimeoutError'));
    const handler = createHandler({ describeClient, log });
    await expect(handler(makeEvent('dcr_abc123'))).rejects.toThrow('Client not allowed');
  });

  describe('cache', () => {
    it('cache hit avoids a second describe call', async () => {
      const describeClient = makeDescribe();
      const handler = createHandler({ describeClient, log });
      const ev = makeEvent('dcr_cached');
      await handler(ev);
      await handler(ev);
      expect(describeClient).toHaveBeenCalledTimes(1);
    });

    it('cache hit is logged with cached:true', async () => {
      const describeClient = makeDescribe();
      const handler = createHandler({ describeClient, log });
      const ev = makeEvent('dcr_cached');
      await handler(ev);
      await handler(ev);
      const lines = log.mock.calls.map(
        (c: unknown[]) => JSON.parse(String(c[0])) as Record<string, unknown>,
      );
      expect(lines.some((l) => l['cached'] === true)).toBe(true);
    });

    it('cache expires after 5 minutes and describe is called again', async () => {
      let currentTime = 0;
      const describeClient = makeDescribe();
      const handler = createHandler({ describeClient, log, now: () => currentTime });

      await handler(makeEvent('dcr_expires'));
      expect(describeClient).toHaveBeenCalledTimes(1);

      // Still within 5 minutes — cache hit.
      currentTime = 5 * 60 * 1000 - 1;
      await handler(makeEvent('dcr_expires'));
      expect(describeClient).toHaveBeenCalledTimes(1);

      // One millisecond past the TTL — cache miss.
      currentTime = 5 * 60 * 1000 + 1;
      await handler(makeEvent('dcr_expires'));
      expect(describeClient).toHaveBeenCalledTimes(2);
    });

    it('a negative cached decision is also cached and throws without a second describe', async () => {
      const describeClient = makeDescribe(['https://evil.example/cb']);
      const handler = createHandler({ describeClient, log });
      const ev = makeEvent('dcr_evil');

      await expect(handler(ev)).rejects.toThrow('Client not allowed');
      await expect(handler(ev)).rejects.toThrow('Client not allowed');

      expect(describeClient).toHaveBeenCalledTimes(1);
    });

    it('errors during describe are not cached (describe is called again on the next invocation)', async () => {
      const describeClient = vi
        .fn()
        .mockRejectedValueOnce(new Error('timeout'))
        .mockResolvedValueOnce({ CallbackURLs: ['http://localhost/cb'] });
      const handler = createHandler({ describeClient, log });
      const ev = makeEvent('dcr_flaky');

      await expect(handler(ev)).rejects.toThrow('Client not allowed');
      await expect(handler(ev)).resolves.toBe(ev);
      expect(describeClient).toHaveBeenCalledTimes(2);
    });
  });

  describe('logging', () => {
    it('logs exactly one line per invocation', async () => {
      const handler = createHandler({ describeClient: makeDescribe(), log });
      await handler(makeEvent('dcr_one'));
      expect(log).toHaveBeenCalledTimes(1);
    });

    it('logged line contains clientId and decision only — no URL and no secret', async () => {
      const describeClient = vi.fn().mockResolvedValue({
        CallbackURLs: ['http://localhost/cb'],
        ClientSecret: 'super-secret',
      });
      const handler = createHandler({ describeClient, log });
      await handler(makeEvent('dcr_check'));
      const logged = String(log.mock.calls[0]?.[0]);
      const parsed = JSON.parse(logged) as Record<string, unknown>;
      expect(parsed).toHaveProperty('clientId');
      expect(parsed).toHaveProperty('decision');
      expect(parsed).toHaveProperty('cached');
      // No URLs or secrets in the log line.
      expect(logged).not.toMatch(/https?:\/\//);
      expect(logged).not.toContain('super-secret');
      expect(logged).not.toContain('localhost');
      // No extra fields.
      expect(Object.keys(parsed)).toEqual(['clientId', 'decision', 'cached']);
    });

    it('logs decision:false and does not include URL when describe fails', async () => {
      const describeClient = vi.fn().mockRejectedValue(new Error('error'));
      const handler = createHandler({ describeClient, log });
      await expect(handler(makeEvent('dcr_fail'))).rejects.toThrow();
      const parsed = JSON.parse(String(log.mock.calls[0]?.[0])) as Record<string, unknown>;
      expect(parsed['decision']).toBe(false);
      expect(parsed['cached']).toBe(false);
    });
  });

  it('allows a dcr_ client whose callback matches EXTRA_REDIRECT_URIS', async () => {
    vi.stubEnv('EXTRA_REDIRECT_URIS', JSON.stringify(['https://claude.ai/api/mcp/auth_callback']));
    const describeClient = makeDescribe(['https://claude.ai/api/mcp/auth_callback']);
    const handler = createHandler({ describeClient, log });
    const ev = makeEvent('dcr_hosted');
    await expect(handler(ev)).resolves.toBe(ev);
  });

  it('allows a dcr_ client whose callback is on a trusted host', async () => {
    vi.stubEnv('TRUSTED_REDIRECT_HOSTS', JSON.stringify(['app.example.com']));
    const describeClient = makeDescribe(['https://app.example.com/callback']);
    const handler = createHandler({ describeClient, log });
    const ev = makeEvent('dcr_trusted');
    await expect(handler(ev)).resolves.toBe(ev);
  });

  it('refuses a dcr_ client whose callback is on a host not in TRUSTED_REDIRECT_HOSTS', async () => {
    vi.stubEnv('TRUSTED_REDIRECT_HOSTS', JSON.stringify(['app.example.com']));
    const describeClient = makeDescribe(['https://evil.example/callback']);
    const handler = createHandler({ describeClient, log });
    await expect(handler(makeEvent('dcr_evil'))).rejects.toThrow('Client not allowed');
  });

  describe('RefusedTokens metric', () => {
    const parse = (call: unknown[] | undefined) =>
      JSON.parse(String(call?.[0])) as Record<string, unknown>;

    beforeEach(() => {
      vi.stubEnv('METRIC_NAMESPACE', 'sample/DcrGuard');
    });

    it('adds RefusedTokens in embedded metric format to a refusal by decision', async () => {
      const handler = createHandler({
        describeClient: makeDescribe(['https://evil.example/cb']),
        log,
      });
      await expect(handler(makeEvent('dcr_evil'))).rejects.toThrow('Client not allowed');
      expect(log).toHaveBeenCalledTimes(1);
      const line = parse(log.mock.calls[0]);
      expect(line['RefusedTokens']).toBe(1);
      expect(JSON.stringify(line['_aws'])).toContain('"Namespace":"sample/DcrGuard"');
      expect(JSON.stringify(line)).not.toContain('evil.example');
    });

    it('also counts a refusal from the cache', async () => {
      const handler = createHandler({
        describeClient: makeDescribe(['https://evil.example/cb']),
        log,
      });
      await expect(handler(makeEvent('dcr_evil'))).rejects.toThrow();
      await expect(handler(makeEvent('dcr_evil'))).rejects.toThrow();
      expect(parse(log.mock.calls[1])['RefusedTokens']).toBe(1);
      expect(parse(log.mock.calls[1])['cached']).toBe(true);
    });

    it('does not count a failed describe call or an allowed client', async () => {
      const failing = createHandler({
        describeClient: vi.fn().mockRejectedValue(new Error('x')),
        log,
      });
      await expect(failing(makeEvent('dcr_fail'))).rejects.toThrow();
      const allowed = createHandler({ describeClient: makeDescribe(), log });
      await allowed(makeEvent('dcr_ok'));
      for (const call of log.mock.calls) expect(parse(call)).not.toHaveProperty('RefusedTokens');
    });

    it('emits no metric without METRIC_NAMESPACE', async () => {
      vi.stubEnv('METRIC_NAMESPACE', '');
      const handler = createHandler({
        describeClient: makeDescribe(['https://evil.example/cb']),
        log,
      });
      await expect(handler(makeEvent('dcr_evil'))).rejects.toThrow();
      expect(parse(log.mock.calls[0])).not.toHaveProperty('_aws');
    });
  });

  describe('consent check', () => {
    const SUB = '11111111-2222-3333-4444-555555555555';
    const CIMD = 'https://client.example/oauth/client.json';
    const SCOPE = 'https://mcp.example.com/mcp/rentals.read';
    const OTHER_SCOPE = 'https://mcp.example.com/runtime/mcp/rentals.read';
    const NOW = 1_800_000_000_000;
    const parse = (call: unknown[] | undefined) =>
      JSON.parse(String(call?.[0])) as Record<string, unknown>;

    function consentEvent(
      clientId = CIMD,
      options: { sub?: string; scopes?: string[] | undefined } = {},
      triggerSource = 'TokenGeneration_HostedAuth',
    ) {
      const sub = 'sub' in options ? options.sub : SUB;
      const scopes = 'scopes' in options ? options.scopes : [SCOPE];
      const ev = makeEvent(clientId, triggerSource);
      return {
        ...ev,
        request: {
          userAttributes: sub ? { sub, email: 'user@example.com' } : {},
          ...(scopes ? { scopes } : {}),
        },
      };
    }

    const consents = (...records: { scope: string; expiresAt?: number }[]) =>
      vi.fn().mockResolvedValue(records);
    const handlerWith = (queryConsents = consents()) =>
      createHandler({ describeClient: makeDescribe(), queryConsents, now: () => NOW, log });

    it('formats the sort key as client ID, space, scope', () => {
      expect(consentSortKey(CIMD, SCOPE)).toBe(`${CIMD} ${SCOPE}`);
    });

    it('changes nothing when CONSENT_PROBE and CONSENT_MODE are unset', async () => {
      const queryConsents = consents();
      const ev = consentEvent();
      await expect(handlerWith(queryConsents)(ev)).resolves.toBe(ev);
      expect(queryConsents).not.toHaveBeenCalled();
      expect(log).not.toHaveBeenCalled();
    });

    it('logs triggerSource, clientId, sub, scopes and key names when CONSENT_PROBE is true', async () => {
      vi.stubEnv('CONSENT_PROBE', 'true');
      await handlerWith()(consentEvent(CIMD, {}, 'TokenGeneration_RefreshTokens'));
      expect(log).toHaveBeenCalledTimes(1);
      expect(parse(log.mock.calls[0])).toEqual({
        probe: 'consent',
        triggerSource: 'TokenGeneration_RefreshTokens',
        clientId: CIMD,
        sub: SUB,
        callerContextKeys: ['awsSdkVersion', 'clientId'],
        requestKeys: ['scopes', 'userAttributes'],
        scopes: [SCOPE],
        consent: null,
      });
      expect(String(log.mock.calls[0]?.[0])).not.toContain('user@example.com');
    });

    describe('with CONSENT_MODE=enforce', () => {
      beforeEach(() => {
        vi.stubEnv('CONSENT_MODE', 'enforce');
        vi.stubEnv('METRIC_NAMESPACE', 'sample/DcrGuard');
      });

      it('looks up the consents of this user for this client', async () => {
        const queryConsents = consents({ scope: SCOPE });
        await handlerWith(queryConsents)(consentEvent());
        expect(queryConsents).toHaveBeenCalledWith(SUB, CIMD);
      });

      it('allows a token whose every scope has a consent record', async () => {
        const ev = consentEvent(CIMD, { scopes: [SCOPE, OTHER_SCOPE] });
        const handler = handlerWith(consents({ scope: SCOPE }, { scope: OTHER_SCOPE }));
        await expect(handler(ev)).resolves.toBe(ev);
      });

      it('refuses a CIMD client without consent and counts the refusal', async () => {
        await expect(handlerWith()(consentEvent())).rejects.toThrow('Consent required');
        const line = parse(log.mock.calls[0]);
        expect(line).toMatchObject({ clientId: CIMD, decision: false, reason: 'consent' });
        expect(line).toHaveProperty('RefusedTokens', 1);
      });

      it('refuses when one scope of the token has no consent', async () => {
        const handler = handlerWith(consents({ scope: SCOPE }));
        await expect(handler(consentEvent(CIMD, { scopes: [SCOPE, OTHER_SCOPE] }))).rejects.toThrow(
          'Consent required',
        );
      });

      it('accepts a consent that expires later and refuses one that has expired', async () => {
        const later = consents({ scope: SCOPE, expiresAt: NOW / 1000 + 60 });
        await expect(handlerWith(later)(consentEvent())).resolves.toBeDefined();
        const expired = consents({ scope: SCOPE, expiresAt: NOW / 1000 - 1 });
        await expect(handlerWith(expired)(consentEvent())).rejects.toThrow('Consent required');
      });

      it('checks refresh tokens too', async () => {
        const ev = consentEvent(CIMD, {}, 'TokenGeneration_RefreshTokens');
        await expect(handlerWith()(ev)).rejects.toThrow('Consent required');
      });

      it('refuses a token without sub or without scopes', async () => {
        const handler = handlerWith(consents({ scope: SCOPE }));
        await expect(handler(consentEvent(CIMD, { sub: '' }))).rejects.toThrow('Consent required');
        await expect(handler(consentEvent(CIMD, { scopes: undefined }))).rejects.toThrow(
          'Consent required',
        );
        await expect(handler(consentEvent(CIMD, { scopes: [] }))).rejects.toThrow(
          'Consent required',
        );
      });

      it('fails closed when the lookup fails, as an error and not as a refusal', async () => {
        const queryConsents = vi.fn().mockRejectedValue(new Error('timeout'));
        await expect(handlerWith(queryConsents)(consentEvent())).rejects.toThrow(
          'Consent required',
        );
        const line = parse(log.mock.calls[0]);
        expect(line).toMatchObject({ decision: false, reason: 'consent_error' });
        expect(line).not.toHaveProperty('RefusedTokens');
      });

      it('uses CONSENT_MESSAGE as the error text', async () => {
        vi.stubEnv('CONSENT_MESSAGE', 'Consent required: sign in again from your MCP client');
        await expect(handlerWith()(consentEvent())).rejects.toThrow(
          'Consent required: sign in again from your MCP client',
        );
      });

      it('checks consent before the redirect URI guard for dcr_ clients', async () => {
        const describeClient = makeDescribe(['http://localhost/cb']);
        const handler = createHandler({ describeClient, queryConsents: consents(), log });
        await expect(handler(consentEvent('dcr_abc'))).rejects.toThrow('Consent required');
        expect(describeClient).not.toHaveBeenCalled();
      });

      it('runs the redirect URI guard for a dcr_ client with consent', async () => {
        const describeClient = makeDescribe(['https://evil.example/cb']);
        const handler = createHandler({
          describeClient,
          queryConsents: consents({ scope: SCOPE }),
          log,
        });
        await expect(handler(consentEvent('dcr_evil'))).rejects.toThrow('Client not allowed');
      });

      it('does not check clients that you register yourself', async () => {
        const queryConsents = consents();
        const ev = consentEvent('1example23clientid45abcdef');
        await expect(handlerWith(queryConsents)(ev)).resolves.toBe(ev);
        expect(queryConsents).not.toHaveBeenCalled();
      });

      it('logs one consent decision line for a CIMD client that passes consent', async () => {
        const ev = consentEvent(CIMD, {}, 'TokenGeneration_HostedAuth');
        const handler = handlerWith(consents({ scope: SCOPE }));
        await expect(handler(ev)).resolves.toBe(ev);
        expect(log).toHaveBeenCalledTimes(1);
        const line = parse(log.mock.calls[0]);
        expect(line).toEqual({
          clientId: CIMD,
          decision: true,
          cached: false,
          reason: 'consent',
          sub: SUB,
          triggerSource: 'TokenGeneration_HostedAuth',
        });
      });

      it('adds consent, sub and triggerSource to the dcr_ decision line when consent passes', async () => {
        const describeClient = makeDescribe(['http://localhost/cb']);
        const handler = createHandler({
          describeClient,
          queryConsents: consents({ scope: SCOPE }),
          now: () => NOW,
          log,
        });
        const ev = consentEvent('dcr_abc');
        await expect(handler(ev)).resolves.toBe(ev);
        expect(log).toHaveBeenCalledTimes(1);
        const line = parse(log.mock.calls[0]);
        expect(line).toEqual({
          clientId: 'dcr_abc',
          decision: true,
          cached: false,
          consent: true,
          sub: SUB,
          triggerSource: 'TokenGeneration_HostedAuth',
        });
      });

      it('adds consent:true to the dcr_ decision line on a cache hit', async () => {
        const describeClient = makeDescribe(['http://localhost/cb']);
        const handler = createHandler({
          describeClient,
          queryConsents: consents({ scope: SCOPE }),
          now: () => NOW,
          log,
        });
        const ev = consentEvent('dcr_cached2');
        await handler(ev);
        log.mockClear();
        await handler(ev);
        expect(log).toHaveBeenCalledTimes(1);
        const line = parse(log.mock.calls[0]);
        expect(line).toMatchObject({ cached: true, consent: true });
      });

      it('refusal line for consent carries sub and triggerSource', async () => {
        const ev = consentEvent(CIMD, {}, 'TokenGeneration_RefreshTokens');
        await expect(handlerWith()(ev)).rejects.toThrow('Consent required');
        const line = parse(log.mock.calls[0]);
        expect(line).toMatchObject({
          reason: 'consent',
          sub: SUB,
          triggerSource: 'TokenGeneration_RefreshTokens',
        });
      });

      it('refusal line for consent_error carries sub and triggerSource', async () => {
        const queryConsents = vi.fn().mockRejectedValue(new Error('timeout'));
        const ev = consentEvent(CIMD, {}, 'TokenGeneration_Authentication');
        await expect(handlerWith(queryConsents)(ev)).rejects.toThrow('Consent required');
        const line = parse(log.mock.calls[0]);
        expect(line).toMatchObject({
          reason: 'consent_error',
          sub: SUB,
          triggerSource: 'TokenGeneration_Authentication',
        });
      });

      it('sub and triggerSource are null when absent from the event', async () => {
        const ev = {
          ...makeEvent(CIMD),
          request: { userAttributes: {} },
        };
        await expect(handlerWith()(ev)).rejects.toThrow('Consent required');
        const line = parse(log.mock.calls[0]);
        expect(line.sub).toBeNull();
        expect(line.triggerSource).not.toBeNull(); // makeEvent always sets triggerSource
      });
    });

    it('does not add sub or triggerSource to the dcr_ decision line when consent is not applicable', async () => {
      // CONSENT_MODE not set → consent === null, no sub/triggerSource in DCR line
      const describeClient = makeDescribe(['http://localhost/cb']);
      const handler = createHandler({ describeClient, log });
      const ev = makeEvent('dcr_plain');
      await expect(handler(ev)).resolves.toBe(ev);
      const line = parse(log.mock.calls[0]);
      expect(line).not.toHaveProperty('sub');
      expect(line).not.toHaveProperty('triggerSource');
      expect(line).not.toHaveProperty('consent');
    });
  });
});
