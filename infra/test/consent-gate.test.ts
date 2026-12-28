import { createHash } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { consentSortKey as gateSortKey } from '../lambda/consent-gate/aws.mjs';
import {
  AUTHORIZE_PATH,
  CALLBACK_PATH,
  DECISION_PATH,
  ORIGIN_SECRET_HEADER,
  TXN_COOKIE,
  consentHost,
  createHandler,
  redirectUriAllowed,
} from '../lambda/consent-gate/index.mjs';
import { describeScope, renderConsentPage } from '../lambda/consent-gate/page.mjs';
import { consentSortKey as triggerSortKey } from '../lambda/dcr-guard/trigger.mjs';
import {
  CONSENT_AUTHORIZE_PATH,
  CONSENT_CALLBACK_PATH,
  CONSENT_DECISION_PATH,
  CONSENT_ORIGIN_SECRET_HEADER,
} from '../lib/consent-gate';

const LOGIN = 'https://auth.example.com';
const ORIGIN = 'https://mcp.example.com';
const GATE_CLIENT = 'gateclient123';
const POOL = 'eu-central-1_POOL';
const ISSUER = `https://cognito-idp.eu-central-1.amazonaws.com/${POOL}`;
const SECRET = 'origin-secret-value';
const SUB = '11111111-2222-3333-4444-555555555555';
const NOW = 1_800_000_000_000;
const CIMD = 'https://client.example/oauth/client.json';
const SCOPE = `${ORIGIN}/mcp/rentals.read`;

const CIMD_DOCUMENT = {
  client_id: CIMD,
  client_name: 'Example <Client>',
  redirect_uris: ['http://localhost/callback'],
};

function authorizeQuery(overrides: Record<string, string | undefined> = {}): string {
  const params: Record<string, string | undefined> = {
    response_type: 'code',
    client_id: CIMD,
    redirect_uri: 'http://localhost:4711/callback',
    state: 'client-state',
    code_challenge: 'client-challenge',
    code_challenge_method: 'S256',
    resource: `${ORIGIN}/mcp`,
    scope: SCOPE,
    ...overrides,
  };
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) if (value !== undefined) query.set(key, value);
  return query.toString();
}

interface GateResponse {
  statusCode: number;
  headers: Record<string, string>;
  cookies: string[];
  body: string;
}

interface Pending {
  state: string;
  verifier: string;
  query: string;
  clientId: string;
  scopes: string[];
  expiresAt: number;
  sub?: string;
  csrf?: string;
}

interface ConsentRecord {
  sub: string;
  clientId: string;
  scope: string;
  redirectHost: string;
  grantedAt?: number;
  expiresAt?: number;
  clientName?: string;
}

function memoryStore(initial: ConsentRecord[] = []) {
  const pending = new Map<string, Pending>();
  const consents: ConsentRecord[] = [...initial];
  const copy = <T>(value: T): T => (value === undefined ? value : structuredClone(value));
  return {
    pending,
    consents,
    getPending: vi.fn((id: string) => Promise.resolve(copy(pending.get(id)))),
    putPending: vi.fn((id: string, item: Pending) => {
      pending.set(id, copy(item));
      return Promise.resolve();
    }),
    takePending: vi.fn((id: string) => {
      const item = pending.get(id);
      pending.delete(id);
      return Promise.resolve(item);
    }),
    getConsents: vi.fn((sub: string, clientId: string) =>
      Promise.resolve(
        consents
          .filter((c) => c.sub === sub && c.clientId === clientId)
          .map(({ scope, redirectHost, expiresAt }) => ({ scope, redirectHost, expiresAt })),
      ),
    ),
    putConsents: vi.fn((sub: string, clientId: string, records: Omit<ConsentRecord, 'sub'>[]) => {
      for (const r of records) consents.push({ ...r, sub, clientId });
      return Promise.resolve();
    }),
  };
}

function idToken(claims: Record<string, unknown>): string {
  const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
  return `${part({ alg: 'RS256' })}.${part(claims)}.signature`;
}

const validClaims = {
  iss: ISSUER,
  aud: GATE_CLIENT,
  token_use: 'id',
  exp: NOW / 1000 + 300,
  sub: SUB,
  email: 'user@example.com',
};

function fakeFetch({
  document = CIMD_DOCUMENT,
  claims = validClaims,
  tokenStatus = 200,
}: { document?: unknown; claims?: Record<string, unknown>; tokenStatus?: number } = {}) {
  return vi.fn((url: string) => {
    if (url === `${LOGIN}/oauth2/token`) {
      return Promise.resolve({
        ok: tokenStatus === 200,
        status: tokenStatus,
        json: () => Promise.resolve({ id_token: idToken(claims) }),
      });
    }
    return Promise.resolve({
      ok: true,
      status: 200,
      text: () => Promise.resolve(JSON.stringify(document)),
    });
  });
}

function event(
  method: string,
  rawPath: string,
  {
    query = '',
    cookies,
    headers = {},
    body,
    isBase64Encoded = false,
  }: {
    query?: string;
    cookies?: string[];
    headers?: Record<string, string>;
    body?: string;
    isBase64Encoded?: boolean;
  } = {},
) {
  return {
    rawPath,
    rawQueryString: query,
    cookies,
    headers: { [ORIGIN_SECRET_HEADER]: SECRET, ...headers },
    requestContext: { http: { method } },
    body,
    isBase64Encoded,
  };
}

describe('consent gate', () => {
  let log: ReturnType<typeof vi.fn>;
  let store: ReturnType<typeof memoryStore>;
  let fetchImpl: ReturnType<typeof fakeFetch>;
  let describeClient: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    log = vi.fn();
    store = memoryStore();
    fetchImpl = fakeFetch();
    describeClient = vi.fn((_pool: string, clientId: string) =>
      Promise.resolve(
        clientId === GATE_CLIENT
          ? { ClientSecret: 'gate-secret' }
          : { ClientName: 'Some DCR client', CallbackURLs: ['http://127.0.0.1/callback'] },
      ),
    );
    vi.stubEnv('LOGIN_BASE_URL', LOGIN);
    vi.stubEnv('ORIGIN', ORIGIN);
    vi.stubEnv('CLIENT_ID', GATE_CLIENT);
    vi.stubEnv('USER_POOL_ID', POOL);
    vi.stubEnv('ISSUER', ISSUER);
    vi.stubEnv('CIMD_URLS', JSON.stringify([CIMD]));
    vi.stubEnv('CONSENT_TTL_DAYS', '');
  });

  afterEach(() => {
    vi.unstubAllEnvs();
  });

  const gate = (overrides: Record<string, unknown> = {}) =>
    createHandler({
      fetchImpl,
      describeClient,
      store,
      getOriginSecret: () => Promise.resolve(SECRET),
      now: () => NOW,
      log,
      ...overrides,
    }) as (ev: ReturnType<typeof event>) => Promise<GateResponse>;

  const cookieOf = (response: GateResponse) => response.cookies[0]!.split(';')[0]!;
  const logged = () => log.mock.calls.map((call) => JSON.parse(String(call[0])) as object);

  /** Runs authorize and callback; returns the callback response and the transaction cookie. */
  async function signIn(handler = gate(), query = authorizeQuery()) {
    const start = await handler(event('GET', AUTHORIZE_PATH, { query }));
    const state = new URL(start.headers.location!).searchParams.get('state')!;
    const cookie = cookieOf(start);
    const response = await handler(
      event('GET', CALLBACK_PATH, { query: `code=gate-code&state=${state}`, cookies: [cookie] }),
    );
    return { start, response, cookie };
  }

  function csrfOf(cookie: string): string {
    return store.pending.get(cookie.slice(TXN_COOKIE.length + 1))!.csrf!;
  }

  async function decide(handler: ReturnType<typeof gate>, cookie: string, decision: string) {
    const body = new URLSearchParams({ csrf: csrfOf(cookie), decision }).toString();
    return handler(
      event('POST', DECISION_PATH, { cookies: [cookie], headers: { origin: ORIGIN }, body }),
    );
  }

  it('uses the same paths and header as the CDK construct and the same key as the trigger', () => {
    expect(AUTHORIZE_PATH).toBe(CONSENT_AUTHORIZE_PATH);
    expect(CALLBACK_PATH).toBe(CONSENT_CALLBACK_PATH);
    expect(DECISION_PATH).toBe(CONSENT_DECISION_PATH);
    expect(ORIGIN_SECRET_HEADER).toBe(CONSENT_ORIGIN_SECRET_HEADER);
    expect(gateSortKey(CIMD, SCOPE)).toBe(triggerSortKey(CIMD, SCOPE));
  });

  describe('origin check', () => {
    it('answers 403 without or with a wrong origin secret', async () => {
      const handler = gate();
      for (const value of [undefined, 'wrong']) {
        const ev = event('GET', AUTHORIZE_PATH, { query: authorizeQuery() });
        if (value === undefined)
          delete (ev.headers as Record<string, string>)[ORIGIN_SECRET_HEADER];
        else ev.headers[ORIGIN_SECRET_HEADER] = value;
        expect((await handler(ev)).statusCode).toBe(403);
      }
      expect(fetchImpl).not.toHaveBeenCalled();
    });

    it('answers 503 when the origin secret cannot be read', async () => {
      const handler = gate({ getOriginSecret: () => Promise.reject(new Error('denied')) });
      const response = await handler(event('GET', AUTHORIZE_PATH, { query: authorizeQuery() }));
      expect(response.statusCode).toBe(503);
    });
  });

  describe('authorize', () => {
    it('forwards clients that you register yourself straight to managed login', async () => {
      const query = authorizeQuery({ client_id: '1example23clientid45abcdef' });
      const response = await gate()(event('GET', AUTHORIZE_PATH, { query }));
      expect(response.statusCode).toBe(302);
      expect(response.headers.location).toBe(`${LOGIN}/oauth2/authorize?${query}`);
      expect(store.putPending).not.toHaveBeenCalled();
    });

    it('refuses a CIMD client that the CIMD policy does not list, without fetching', async () => {
      const query = authorizeQuery({ client_id: 'https://other.example/client.json' });
      const response = await gate()(event('GET', AUTHORIZE_PATH, { query }));
      expect(response.statusCode).toBe(400);
      expect(fetchImpl).not.toHaveBeenCalled();
    });

    it('fetches the CIMD document without following redirects', async () => {
      await gate()(event('GET', AUTHORIZE_PATH, { query: authorizeQuery() }));
      const [url, init] = fetchImpl.mock.calls[0] as unknown as [string, RequestInit];
      expect(url).toBe(CIMD);
      expect(init.redirect).toBe('error');
    });

    it('refuses a document that names another client_id', async () => {
      fetchImpl = fakeFetch({ document: { ...CIMD_DOCUMENT, client_id: 'https://evil.example/' } });
      const response = await gate()(event('GET', AUTHORIZE_PATH, { query: authorizeQuery() }));
      expect(response.statusCode).toBe(400);
    });

    it('refuses a redirect URI that the client does not list', async () => {
      const query = authorizeQuery({ redirect_uri: 'https://evil.example/callback' });
      const response = await gate()(event('GET', AUTHORIZE_PATH, { query }));
      expect(response.statusCode).toBe(400);
      expect(store.putPending).not.toHaveBeenCalled();
    });

    it('refuses a request without scope', async () => {
      const query = authorizeQuery({ scope: undefined });
      expect((await gate()(event('GET', AUTHORIZE_PATH, { query }))).statusCode).toBe(400);
    });

    it("signs the user in through the gate's own client with openid, email and PKCE", async () => {
      const response = await gate()(event('GET', AUTHORIZE_PATH, { query: authorizeQuery() }));
      expect(response.statusCode).toBe(302);
      const signIn = new URL(response.headers.location!);
      expect(`${signIn.origin}${signIn.pathname}`).toBe(`${LOGIN}/oauth2/authorize`);
      expect(Object.fromEntries(signIn.searchParams)).toMatchObject({
        client_id: GATE_CLIENT,
        redirect_uri: `${ORIGIN}${CALLBACK_PATH}`,
        scope: 'openid email',
        code_challenge_method: 'S256',
      });
      const pending = [...store.pending.values()][0]!;
      expect(signIn.searchParams.get('state')).toBe(pending.state);
      expect(signIn.searchParams.get('code_challenge')).toBe(
        createHash('sha256').update(pending.verifier).digest('base64url'),
      );
      expect(pending).toMatchObject({
        query: authorizeQuery(),
        clientId: CIMD,
        scopes: [SCOPE],
        expiresAt: NOW / 1000 + 600,
      });
    });

    it('keeps only an opaque ID in a secure cookie on /consent', async () => {
      const response = await gate()(event('GET', AUTHORIZE_PATH, { query: authorizeQuery() }));
      const setCookie = response.cookies[0]!;
      expect(setCookie).toMatch(new RegExp(`^${TXN_COOKIE}=[A-Za-z0-9_-]{24};`));
      for (const flag of ['Path=/consent', 'Secure', 'HttpOnly', 'SameSite=Lax']) {
        expect(setCookie).toContain(flag);
      }
    });

    it('reads a dcr_ client from the user pool', async () => {
      const query = authorizeQuery({
        client_id: 'dcr_abc',
        redirect_uri: 'http://127.0.0.1:5000/callback',
      });
      const response = await gate()(event('GET', AUTHORIZE_PATH, { query }));
      expect(response.statusCode).toBe(302);
      expect(describeClient).toHaveBeenCalledWith(POOL, 'dcr_abc');
      expect([...store.pending.values()][0]).toMatchObject({
        kind: 'dcr',
        clientName: 'Some DCR client',
      });
    });

    describe('redirect URI allowlist policy', () => {
      const HTTPS_REDIRECT = 'https://app.example.com/callback';
      const HTTPS_CIMD_DOC = { ...CIMD_DOCUMENT, redirect_uris: [HTTPS_REDIRECT] };

      it('accepts a loopback redirect URI with no TRUSTED_REDIRECT_HOSTS set', async () => {
        // Default authorizeQuery uses a loopback URI; no env var needed.
        const response = await gate()(event('GET', AUTHORIZE_PATH, { query: authorizeQuery() }));
        expect(response.statusCode).toBe(302);
        expect(store.putPending).toHaveBeenCalled();
      });

      it('refuses a CIMD https redirect URI when TRUSTED_REDIRECT_HOSTS is empty', async () => {
        fetchImpl = fakeFetch({ document: HTTPS_CIMD_DOC });
        const query = authorizeQuery({ redirect_uri: HTTPS_REDIRECT });
        const response = await gate()(event('GET', AUTHORIZE_PATH, { query }));
        expect(response.statusCode).toBe(400);
        expect(store.putPending).not.toHaveBeenCalled();
        expect(logged()).toContainEqual(
          expect.objectContaining({ step: 'authorize', outcome: 'redirect_not_allowed' }),
        );
      });

      it('allows a CIMD https redirect URI when the host is in TRUSTED_REDIRECT_HOSTS', async () => {
        vi.stubEnv('TRUSTED_REDIRECT_HOSTS', JSON.stringify(['app.example.com']));
        fetchImpl = fakeFetch({ document: HTTPS_CIMD_DOC });
        const query = authorizeQuery({ redirect_uri: HTTPS_REDIRECT });
        const response = await gate()(event('GET', AUTHORIZE_PATH, { query }));
        expect(response.statusCode).toBe(302);
        expect(store.putPending).toHaveBeenCalled();
      });

      it('refuses a DCR https redirect URI when TRUSTED_REDIRECT_HOSTS is empty', async () => {
        describeClient = vi.fn((_pool: string, clientId: string) =>
          Promise.resolve(
            clientId === GATE_CLIENT
              ? { ClientSecret: 'gate-secret' }
              : { ClientName: 'DCR with HTTPS', CallbackURLs: [HTTPS_REDIRECT] },
          ),
        );
        const query = authorizeQuery({ client_id: 'dcr_https', redirect_uri: HTTPS_REDIRECT });
        const response = await gate()(event('GET', AUTHORIZE_PATH, { query }));
        expect(response.statusCode).toBe(400);
        expect(logged()).toContainEqual(
          expect.objectContaining({ step: 'authorize', outcome: 'redirect_not_allowed' }),
        );
      });

      it('allows a DCR https redirect URI when the host is in TRUSTED_REDIRECT_HOSTS', async () => {
        vi.stubEnv('TRUSTED_REDIRECT_HOSTS', JSON.stringify(['app.example.com']));
        describeClient = vi.fn((_pool: string, clientId: string) =>
          Promise.resolve(
            clientId === GATE_CLIENT
              ? { ClientSecret: 'gate-secret' }
              : { ClientName: 'DCR with HTTPS', CallbackURLs: [HTTPS_REDIRECT] },
          ),
        );
        const query = authorizeQuery({ client_id: 'dcr_https', redirect_uri: HTTPS_REDIRECT });
        const response = await gate()(event('GET', AUTHORIZE_PATH, { query }));
        expect(response.statusCode).toBe(302);
        expect(store.putPending).toHaveBeenCalled();
      });

      it('forwards a registered client with an https redirect URI regardless of trusted hosts', async () => {
        // Registered clients skip the allowlist policy entirely.
        const query = authorizeQuery({
          client_id: '1registered23clientid45',
          redirect_uri: HTTPS_REDIRECT,
        });
        const response = await gate()(event('GET', AUTHORIZE_PATH, { query }));
        expect(response.statusCode).toBe(302);
        expect(response.headers.location).toContain(LOGIN);
        expect(store.putPending).not.toHaveBeenCalled();
      });

      it('shows the host in the consent page for a CIMD client on a trusted https redirect URI', async () => {
        vi.stubEnv('TRUSTED_REDIRECT_HOSTS', JSON.stringify(['app.example.com']));
        fetchImpl = fakeFetch({ document: HTTPS_CIMD_DOC });
        const handler = gate();
        const { response } = await signIn(
          handler,
          authorizeQuery({ redirect_uri: HTTPS_REDIRECT }),
        );
        expect(response.statusCode).toBe(200);
        expect(response.body).toContain('The website <span class="host">app.example.com</span>');
        expect(response.body).not.toContain('An application on this computer');
      });
    });
  });

  describe('callback', () => {
    it('shows the consent page after a first sign-in', async () => {
      const { response, cookie } = await signIn();
      expect(response.statusCode).toBe(200);
      expect(response.body).toContain('Example &lt;Client&gt;');
      expect(response.body).toContain('An application on this computer');
      expect(response.body).toContain('localhost:4711');
      expect(response.body).toContain('<code>rentals.read</code>');
      expect(response.body).toContain('user@example.com');
      expect(response.body).toContain(`value="${csrfOf(cookie)}"`);
      expect(response.headers['content-security-policy']).toContain(
        `form-action 'self' ${LOGIN} http://localhost:4711`,
      );
      expect(response.headers['content-security-policy']).toContain("frame-ancestors 'none'");
    });

    it('exchanges the code with the client secret and the PKCE verifier', async () => {
      await signIn();
      const [url, init] = fetchImpl.mock.calls[1] as unknown as [string, RequestInit];
      expect(url).toBe(`${LOGIN}/oauth2/token`);
      const body = new URLSearchParams(init.body as string);
      expect(body.get('code')).toBe('gate-code');
      expect(body.get('code_verifier')).toBeTruthy();
      expect((init.headers as Record<string, string>).authorization).toBe(
        `Basic ${Buffer.from(`${GATE_CLIENT}:gate-secret`).toString('base64')}`,
      );
    });

    it('skips the page when the user already allowed every scope for this redirect host', async () => {
      store = memoryStore([{ sub: SUB, clientId: CIMD, scope: SCOPE, redirectHost: 'localhost' }]);
      const { response, cookie } = await signIn();
      expect(response.statusCode).toBe(302);
      expect(response.headers.location).toBe(`${LOGIN}/oauth2/authorize?${authorizeQuery()}`);
      expect(store.pending.has(cookie.slice(TXN_COOKIE.length + 1))).toBe(false);
    });

    it.each([
      ['another redirect host', { redirectHost: '127.0.0.1' }],
      ['an expired consent', { expiresAt: NOW / 1000 - 1 }],
      ['another scope', { scope: `${ORIGIN}/runtime/mcp/rentals.read` }],
    ])('shows the page again for %s', async (_name, change) => {
      store = memoryStore([
        { sub: SUB, clientId: CIMD, scope: SCOPE, redirectHost: 'localhost', ...change },
      ]);
      const { response } = await signIn();
      expect(response.statusCode).toBe(200);
    });

    it('shows the same page again on reload without using the code twice', async () => {
      const handler = gate();
      const { start, cookie } = await signIn(handler);
      const state = new URL(start.headers.location!).searchParams.get('state')!;
      const reload = await handler(
        event('GET', CALLBACK_PATH, { query: `code=gate-code&state=${state}`, cookies: [cookie] }),
      );
      expect(reload.statusCode).toBe(200);
      expect(fetchImpl.mock.calls.filter(([url]) => url === `${LOGIN}/oauth2/token`)).toHaveLength(
        1,
      );
    });

    it('refuses a callback without cookie or with a wrong state', async () => {
      const handler = gate();
      const noCookie = await handler(event('GET', CALLBACK_PATH, { query: 'code=c&state=s' }));
      expect(noCookie.statusCode).toBe(400);
      const start = await handler(event('GET', AUTHORIZE_PATH, { query: authorizeQuery() }));
      const wrong = await handler(
        event('GET', CALLBACK_PATH, { query: 'code=c&state=other', cookies: [cookieOf(start)] }),
      );
      expect(wrong.statusCode).toBe(400);
      expect(fetchImpl.mock.calls.some(([url]) => url === `${LOGIN}/oauth2/token`)).toBe(false);
    });

    it('shows a sign-in error from managed login, escaped', async () => {
      const handler = gate();
      const start = await handler(event('GET', AUTHORIZE_PATH, { query: authorizeQuery() }));
      const response = await handler(
        event('GET', CALLBACK_PATH, { query: 'error=%3Cscript%3E', cookies: [cookieOf(start)] }),
      );
      expect(response.statusCode).toBe(400);
      expect(response.body).toContain('&lt;script&gt;');
      expect(response.body).not.toContain('<script>');
    });

    it.each([
      ['another issuer', { iss: 'https://evil.example' }],
      ['another audience', { aud: 'other-client' }],
      ['an access token', { token_use: 'access' }],
      ['an expired token', { exp: NOW / 1000 - 1 }],
      ['no sub', { sub: undefined }],
    ])('fails closed for an ID token with %s', async (_name, change) => {
      fetchImpl = fakeFetch({ claims: { ...validClaims, ...change } });
      const { response } = await signIn();
      expect(response.statusCode).toBe(502);
      expect(store.putPending).toHaveBeenCalledTimes(1);
    });
  });

  describe('decision', () => {
    it('stores one consent per scope on Allow and forwards the original request', async () => {
      const handler = gate();
      const query = authorizeQuery({ scope: `${SCOPE} openid` });
      const { cookie } = await signIn(handler, query);
      const response = await decide(handler, cookie, 'allow');
      expect(response.statusCode).toBe(303);
      expect(response.headers.location).toBe(`${LOGIN}/oauth2/authorize?${query}`);
      expect(response.cookies[0]).toContain('Max-Age=0');
      expect(store.consents).toEqual([
        {
          sub: SUB,
          clientId: CIMD,
          scope: SCOPE,
          redirectHost: 'localhost',
          clientName: 'Example <Client>',
          grantedAt: NOW / 1000,
          expiresAt: undefined,
        },
        expect.objectContaining({ scope: 'openid', redirectHost: 'localhost' }),
      ]);
    });

    it('sets expiresAt when CONSENT_TTL_DAYS is set', async () => {
      vi.stubEnv('CONSENT_TTL_DAYS', '90');
      const handler = gate();
      const { cookie } = await signIn(handler);
      await decide(handler, cookie, 'allow');
      expect(store.consents[0]!.expiresAt).toBe(NOW / 1000 + 90 * 86400);
    });

    it("redirects Deny to the client's redirect URI with access_denied and its state", async () => {
      const handler = gate();
      const { cookie } = await signIn(handler);
      const response = await decide(handler, cookie, 'deny');
      expect(response.statusCode).toBe(303);
      const target = new URL(response.headers.location!);
      expect(`${target.origin}${target.pathname}`).toBe('http://localhost:4711/callback');
      expect(target.searchParams.get('error')).toBe('access_denied');
      expect(target.searchParams.get('state')).toBe('client-state');
      expect(store.consents).toEqual([]);
    });

    it('accepts each decision once', async () => {
      const handler = gate();
      const { cookie } = await signIn(handler);
      const body = new URLSearchParams({ csrf: csrfOf(cookie), decision: 'allow' }).toString();
      const post = () =>
        handler(
          event('POST', DECISION_PATH, { cookies: [cookie], headers: { origin: ORIGIN }, body }),
        );
      expect((await post()).statusCode).toBe(303);
      expect((await post()).statusCode).toBe(400);
      expect(store.consents).toHaveLength(1);
    });

    it('sends referrer-policy same-origin, so that the form POST carries the real Origin', async () => {
      const { response } = await signIn();
      expect(response.headers['referrer-policy']).toBe('same-origin');
    });

    it('refuses a POST with Origin null and logs the value it got', async () => {
      const handler = gate();
      const { cookie } = await signIn(handler);
      const body = new URLSearchParams({ csrf: csrfOf(cookie), decision: 'allow' }).toString();
      const response = await handler(
        event('POST', DECISION_PATH, { cookies: [cookie], headers: { origin: 'null' }, body }),
      );
      expect(response.statusCode).toBe(403);
      expect(logged()).toContainEqual(
        expect.objectContaining({ step: 'decision', outcome: 'bad_origin', origin: 'null' }),
      );
    });

    it('refuses a POST from another origin', async () => {
      const handler = gate();
      const { cookie } = await signIn(handler);
      const body = new URLSearchParams({ csrf: csrfOf(cookie), decision: 'allow' }).toString();
      const response = await handler(
        event('POST', DECISION_PATH, {
          cookies: [cookie],
          headers: { origin: 'https://evil.example' },
          body,
        }),
      );
      expect(response.statusCode).toBe(403);
      expect(store.consents).toEqual([]);
    });

    it('refuses a wrong CSRF token and drops the pending sign-in', async () => {
      const handler = gate();
      const { cookie } = await signIn(handler);
      const body = new URLSearchParams({ csrf: 'wrong', decision: 'allow' }).toString();
      const response = await handler(
        event('POST', DECISION_PATH, { cookies: [cookie], headers: { origin: ORIGIN }, body }),
      );
      expect(response.statusCode).toBe(400);
      expect(store.consents).toEqual([]);
      expect(store.pending.size).toBe(0);
    });

    it('reads a base64-encoded form body', async () => {
      const handler = gate();
      const { cookie } = await signIn(handler);
      const body = Buffer.from(
        new URLSearchParams({ csrf: csrfOf(cookie), decision: 'allow' }).toString(),
      ).toString('base64');
      const response = await handler(
        event('POST', DECISION_PATH, {
          cookies: [cookie],
          headers: { origin: ORIGIN },
          body,
          isBase64Encoded: true,
        }),
      );
      expect(response.statusCode).toBe(303);
    });

    it('skips the page at the next sign-in after Allow', async () => {
      const handler = gate();
      const first = await signIn(handler);
      await decide(handler, first.cookie, 'allow');
      const second = await signIn(
        handler,
        authorizeQuery({ redirect_uri: 'http://localhost:5000/callback' }),
      );
      expect(second.response.statusCode).toBe(302);
      expect(logged()).toContainEqual(
        expect.objectContaining({ step: 'callback', outcome: 'consented_before', sub: SUB }),
      );
    });
  });

  it('never logs codes, the verifier, the CSRF token or secrets', async () => {
    const handler = gate();
    const { cookie } = await signIn(handler);
    const csrf = csrfOf(cookie);
    const verifier = [...store.pending.values()][0]!.verifier;
    await decide(handler, cookie, 'allow');
    const all = log.mock.calls.map((call) => String(call[0])).join('\n');
    for (const value of ['gate-code', verifier, csrf, 'gate-secret', SECRET]) {
      expect(all).not.toContain(value);
    }
  });

  it('answers unknown routes with 404', async () => {
    const response = await gate()(event('GET', '/consent/other'));
    expect(response.statusCode).toBe(404);
    expect((await gate()(event('POST', AUTHORIZE_PATH))).statusCode).toBe(404);
  });
});

describe('redirect URI helpers', () => {
  it('accepts exact matches and any port on loopback hosts, nothing else', () => {
    const registered = ['http://localhost/callback', 'https://app.example/cb'];
    expect(redirectUriAllowed(registered, 'http://localhost:51234/callback')).toBe(true);
    expect(redirectUriAllowed(registered, 'https://app.example/cb')).toBe(true);
    expect(redirectUriAllowed(registered, 'https://app.example:8443/cb')).toBe(false);
    expect(redirectUriAllowed(registered, 'http://localhost:51234/other')).toBe(false);
    expect(redirectUriAllowed(registered, 'http://127.0.0.1:51234/callback')).toBe(false);
    expect(redirectUriAllowed(registered, 'not a url')).toBe(false);
  });

  it('binds consent to the loopback host name without port, otherwise to the host', () => {
    expect(consentHost('http://localhost:51234/callback')).toBe('localhost');
    expect(consentHost('http://[::1]:5000/cb')).toBe('[::1]');
    expect(consentHost('https://app.example:8443/cb')).toBe('app.example:8443');
  });
});

describe('consent page', () => {
  const base = {
    clientId: CIMD,
    kind: 'cimd' as const,
    clientName: 'Example',
    redirectUri: 'https://app.example/cb',
    scopes: [SCOPE, 'email'],
    email: undefined,
    csrf: 'token',
    decisionPath: DECISION_PATH,
  };

  it('names the document host for CIMD clients and the website for hosted redirects', () => {
    const html = renderConsentPage(base);
    expect(html).toContain('Published by <span class="host">client.example</span>');
    expect(html).toContain('The website <span class="host">app.example</span>');
    expect(html).not.toContain('An application on this computer');
  });

  it('says that dynamically registered names are not verified', () => {
    const html = renderConsentPage({ ...base, kind: 'dcr', clientId: 'dcr_abc' });
    expect(html).toContain('Anyone can register a client');
  });

  it('labels identity scopes and splits resource scopes into server and scope', () => {
    expect(describeScope('email')).toEqual({ label: 'Your email address' });
    expect(describeScope(SCOPE)).toEqual({ name: 'rentals.read', resource: `${ORIGIN}/mcp` });
  });

  it('has no script and escapes the client name', () => {
    const html = renderConsentPage({ ...base, clientName: '<img src=x onerror=alert(1)>' });
    expect(html).not.toContain('<script');
    expect(html).not.toContain('<img');
  });
});
