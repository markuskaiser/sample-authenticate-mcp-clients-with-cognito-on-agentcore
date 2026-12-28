import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { allCallbacksAllowed, isAllowedRedirectUri } from '../lambda/dcr-guard/allowlist.mjs';

describe('isAllowedRedirectUri', () => {
  describe('loopback URIs allowed (http, any port, any path)', () => {
    it.each([
      'http://localhost/',
      'http://localhost/path',
      'http://localhost:3000/path',
      'http://localhost:65535/deep/path',
      'http://127.0.0.1/',
      'http://127.0.0.1:8080/callback',
      'http://[::1]/',
      'http://[::1]:1234/x',
      'http://[::1]:0/oauth/callback',
    ])('allows %s', (uri) => {
      expect(isAllowedRedirectUri(uri)).toBe(true);
    });
  });

  describe('https on loopback is refused', () => {
    it.each(['https://localhost/', 'https://127.0.0.1/', 'https://[::1]/'])('refuses %s', (uri) => {
      expect(isAllowedRedirectUri(uri)).toBe(false);
    });
  });

  it('refuses a URI with a username in userinfo', () => {
    expect(isAllowedRedirectUri('http://user@localhost/')).toBe(false);
  });

  it('refuses a URI with username and password in userinfo', () => {
    expect(isAllowedRedirectUri('http://user:pass@localhost/')).toBe(false);
  });

  it('refuses a hosted URL that is not on the extra list', () => {
    expect(isAllowedRedirectUri('https://claude.ai/api/mcp/auth_callback')).toBe(false);
  });

  it('refuses a malformed URI', () => {
    expect(isAllowedRedirectUri('not-a-uri')).toBe(false);
  });

  it('refuses an empty string', () => {
    expect(isAllowedRedirectUri('')).toBe(false);
  });

  describe('trustedHosts', () => {
    const trusted = ['app.example.com', 'admin.example.com:8443'];

    it('allows https on a trusted host with any path', () => {
      expect(isAllowedRedirectUri('https://app.example.com/callback', [], trusted)).toBe(true);
      expect(isAllowedRedirectUri('https://app.example.com/a/b?x=1', [], trusted)).toBe(true);
    });

    it('compares host names case-insensitively and treats port 443 as the default', () => {
      expect(isAllowedRedirectUri('https://APP.example.com/cb', [], trusted)).toBe(true);
      expect(isAllowedRedirectUri('https://app.example.com:443/cb', [], trusted)).toBe(true);
    });

    it('allows a non-default port only when the entry names it', () => {
      expect(isAllowedRedirectUri('https://admin.example.com:8443/cb', [], trusted)).toBe(true);
      expect(isAllowedRedirectUri('https://admin.example.com/cb', [], trusted)).toBe(false);
      expect(isAllowedRedirectUri('https://app.example.com:8443/cb', [], trusted)).toBe(false);
    });

    it('refuses http, subdomains, look-alike hosts, fragments and userinfo', () => {
      for (const uri of [
        'http://app.example.com/cb',
        'https://sub.app.example.com/cb',
        'https://app.example.com.evil.example/cb',
        'https://evilapp.example.com/cb',
        'https://app.example.com/cb#frag',
        'https://user@app.example.com/cb',
      ]) {
        expect(isAllowedRedirectUri(uri, [], trusted), uri).toBe(false);
      }
    });

    it('refuses https hosts when no host is trusted', () => {
      expect(isAllowedRedirectUri('https://app.example.com/cb')).toBe(false);
    });

    it('applies to every URL in allCallbacksAllowed', () => {
      expect(
        allCallbacksAllowed(['http://localhost/cb', 'https://app.example.com/cb'], [], trusted),
      ).toBe(true);
      expect(
        allCallbacksAllowed(['https://app.example.com/cb', 'https://evil.example/cb'], [], trusted),
      ).toBe(false);
    });
  });

  describe('extraExactUris', () => {
    const hosted = 'https://claude.ai/api/mcp/auth_callback';

    it('allows an exact match from extraExactUris', () => {
      expect(isAllowedRedirectUri(hosted, [hosted])).toBe(true);
    });

    it('refuses a URI that differs only in path', () => {
      expect(isAllowedRedirectUri('https://claude.ai/other', [hosted])).toBe(false);
    });

    it('refuses a URI that differs only in host', () => {
      expect(isAllowedRedirectUri('https://evil.example/api/mcp/auth_callback', [hosted])).toBe(
        false,
      );
    });

    it('refuses a URI that differs only in scheme', () => {
      expect(isAllowedRedirectUri('http://claude.ai/api/mcp/auth_callback', [hosted])).toBe(false);
    });

    it('refuses a URI that differs only in port', () => {
      expect(isAllowedRedirectUri('https://claude.ai:8443/api/mcp/auth_callback', [hosted])).toBe(
        false,
      );
    });

    it('skips malformed entries in extraExactUris and falls through', () => {
      expect(isAllowedRedirectUri(hosted, ['not-a-uri', hosted])).toBe(true);
    });

    it('allows loopback even without it in extraExactUris', () => {
      expect(isAllowedRedirectUri('http://localhost/', [hosted])).toBe(true);
    });
  });
});

describe('allCallbacksAllowed', () => {
  it('returns true when every URL is a loopback URI', () => {
    expect(allCallbacksAllowed(['http://localhost/', 'http://127.0.0.1/cb'])).toBe(true);
  });

  it('returns false for an empty array', () => {
    expect(allCallbacksAllowed([])).toBe(false);
  });

  it('returns false for a missing / non-array value', () => {
    expect(allCallbacksAllowed(undefined as unknown as string[])).toBe(false);
    expect(allCallbacksAllowed(null as unknown as string[])).toBe(false);
  });

  it('returns false when any URL is disallowed', () => {
    expect(allCallbacksAllowed(['http://localhost/', 'https://evil.example/cb'])).toBe(false);
  });

  it('returns false for a single disallowed URL', () => {
    expect(allCallbacksAllowed(['https://claude.ai/api/mcp/auth_callback'])).toBe(false);
  });

  it('respects extraExactUris for every URL in the list', () => {
    const hosted = 'https://claude.ai/api/mcp/auth_callback';
    expect(allCallbacksAllowed([hosted], [hosted])).toBe(true);
  });

  it('returns false when one URL passes extra but another does not', () => {
    const hosted = 'https://claude.ai/api/mcp/auth_callback';
    expect(allCallbacksAllowed([hosted, 'https://evil.example/cb'], [hosted])).toBe(false);
  });
});

describe('consent gate copy', () => {
  it('is identical to the DCR guard allowlist, so both apply the same rule', () => {
    const lambdaDir = join(__dirname, '..', 'lambda');
    expect(readFileSync(join(lambdaDir, 'consent-gate', 'allowlist.mjs'), 'utf8')).toBe(
      readFileSync(join(lambdaDir, 'dcr-guard', 'allowlist.mjs'), 'utf8'),
    );
  });
});
