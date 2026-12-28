// Consent gate (context key consentGate). The facade's authorization server metadata names
// /consent/authorize as authorization_endpoint, so MCP clients send the user's browser here
// instead of to managed login:
//
// 1. GET /consent/authorize?<the MCP client's authorize query>: clients that you register
//    yourself go straight to managed login. For a CIMD client, the gate accepts only document
//    URLs of the CIMD policy and fetches the document; for a dcr_ client it reads the app client.
//    The redirect URI must be one of the client's registered URIs; for CIMD and DCR clients it
//    must also pass the allowlist policy (loopback http, or https on a trusted host, or an exact
//    extra URI). The gate stores the request as a pending sign-in and signs the user in through
//    its own confidential app client (silent when a managed login session exists).
// 2. GET /consent/callback?code&state: checks state, exchanges the code and reads sub. If the
//    user already allowed every requested scope for this client and redirect host, the browser
//    goes on to managed login; otherwise the gate shows the consent page.
// 3. POST /consent/decision: Allow stores one consent record per scope and forwards the MCP
//    client's original authorize query to managed login, unchanged; Deny redirects to the client
//    with error=access_denied.
//
// The pre token generation trigger refuses tokens to CIMD and dcr_ clients without consent, so
// skipping the gate doesn't help: the code it gets can't be exchanged.
//
// Only CloudFront may call the gate: it adds a secret origin header, which the gate checks first.
// Logs one JSON line per request with step, outcome, client ID and redirect host, and sub after
// sign-in. Never logs codes, tokens, the PKCE verifier, the CSRF token or secrets.
//
// Environment: LOGIN_BASE_URL, ORIGIN (https://<MCP host>), CLIENT_ID (the gate's app client),
// USER_POOL_ID, ISSUER (Cognito issuer), CONSENT_TABLE, CIMD_URLS (JSON array of accepted CIMD
// document URLs), CONSENT_TTL_DAYS (optional; unset means consent doesn't expire),
// TRUSTED_REDIRECT_HOSTS (JSON array of https hosts CIMD/DCR clients may redirect to, e.g.
// ["app.example.com"]; default []), EXTRA_REDIRECT_URIS (JSON array of additional exact URIs
// allowed by the policy; default []), ORIGIN_SECRET_ARN.
import crypto from 'node:crypto';
import * as aws from './aws.mjs';
import { isAllowedRedirectUri } from './allowlist.mjs';
import { isLoopback, renderConsentPage, renderMessagePage } from './page.mjs';

export const AUTHORIZE_PATH = '/consent/authorize';
export const CALLBACK_PATH = '/consent/callback';
export const DECISION_PATH = '/consent/decision';
/** Cookie with the ID of the pending sign-in; the sign-in itself stays on the server. */
export const TXN_COOKIE = '__Secure-consent_txn';
/** Header in which CloudFront sends the origin secret. */
export const ORIGIN_SECRET_HEADER = 'x-consent-gate-origin';
const PENDING_TTL_SECONDS = 600;
const MAX_DOCUMENT_BYTES = 65536;
const DOCUMENT_TIMEOUT_MS = 3000;

const b64url = (buffer) => Buffer.from(buffer).toString('base64url');
const random = (bytes) => b64url(crypto.randomBytes(bytes));

function safeEqual(a, b) {
  const left = Buffer.from(String(a ?? ''));
  const right = Buffer.from(String(b ?? ''));
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

/**
 * Whether `requested` is one of the client's redirect URIs. Like Cognito, any port is accepted on
 * loopback hosts (F14); everything else must match exactly.
 */
export function redirectUriAllowed(registered, requested) {
  let wanted;
  try {
    wanted = new URL(requested);
  } catch {
    return false;
  }
  return registered.some((uri) => {
    if (uri === requested) return true;
    if (!isLoopback(uri) || !isLoopback(requested)) return false;
    const known = new URL(uri);
    return (
      known.hostname === wanted.hostname &&
      known.pathname === wanted.pathname &&
      known.search === wanted.search
    );
  });
}

/**
 * The host that a consent is bound to: for loopback redirects the host name without the port,
 * which local clients choose anew on each sign-in; otherwise host and port.
 */
export function consentHost(redirectUri) {
  const url = new URL(redirectUri);
  return isLoopback(redirectUri) ? url.hostname : url.host;
}

const BASE_HEADERS = {
  'cache-control': 'no-store',
  // Not no-referrer: with it, browsers send `Origin: null` on the consent form's POST, which the
  // decision step refuses. same-origin sends no referrer to managed login or the client.
  'referrer-policy': 'same-origin',
  'x-content-type-options': 'nosniff',
};

function csp(formAction = "'none'") {
  return `default-src 'none'; style-src 'unsafe-inline'; form-action ${formAction}; frame-ancestors 'none'; base-uri 'none'`;
}

function redirect(location, cookies = [], statusCode = 302) {
  return {
    statusCode,
    headers: { ...BASE_HEADERS, 'content-security-policy': csp(), location },
    cookies,
    body: '',
  };
}

function html(statusCode, body, cookies = [], formAction) {
  return {
    statusCode,
    headers: {
      ...BASE_HEADERS,
      'content-security-policy': csp(formAction),
      'content-type': 'text/html; charset=utf-8',
    },
    cookies,
    body,
  };
}

const message = (statusCode, title, text, cookies) =>
  html(statusCode, renderMessagePage(title, text), cookies);

function txnCookie(value, maxAge) {
  return `${TXN_COOKIE}=${value}; Path=/consent; Secure; HttpOnly; SameSite=Lax; Max-Age=${maxAge}`;
}
const CLEAR_COOKIE = [txnCookie('', 0)];

function readCookie(event, name) {
  for (const cookie of event.cookies ?? []) {
    const index = cookie.indexOf('=');
    if (index > 0 && cookie.slice(0, index).trim() === name) return cookie.slice(index + 1).trim();
  }
  return undefined;
}

/**
 * Creates the handler with injectable dependencies for testing.
 *
 * @param {object} [deps]
 * @param {function} [deps.fetchImpl] - fetch-compatible function (token endpoint, CIMD documents)
 * @param {function} [deps.describeClient] - (userPoolId, clientId) => app client
 * @param {object} [deps.store] - getPending, putPending, takePending, getConsents, putConsents
 * @param {function} [deps.getOriginSecret] - () => Promise<string>
 * @param {function} [deps.now] - () => number, current time in ms
 * @param {function} [deps.log] - (message: string) => void
 */
export function createHandler({
  fetchImpl = (...args) => fetch(...args),
  describeClient = aws.describeClient,
  store = aws.store,
  getOriginSecret = aws.getOriginSecret,
  now = () => Date.now(),
  log = (msg) => console.log(msg),
} = {}) {
  const record = (fields) => log(JSON.stringify({ gate: 'consent', ...fields }));
  const nowSeconds = () => Math.floor(now() / 1000);
  let ownSecret;

  async function lookupClient(clientId, env) {
    if (clientId.startsWith('https://')) {
      if (!JSON.parse(env.CIMD_URLS ?? '[]').includes(clientId)) return { kind: 'not_accepted' };
      const response = await fetchImpl(clientId, {
        redirect: 'error',
        headers: { accept: 'application/json' },
        signal: AbortSignal.timeout(DOCUMENT_TIMEOUT_MS),
      });
      if (!response.ok) throw new Error(`client document returned ${response.status}`);
      const text = await response.text();
      if (text.length > MAX_DOCUMENT_BYTES) throw new Error('client document too large');
      const doc = JSON.parse(text);
      if (doc.client_id !== clientId) throw new Error('client document names another client_id');
      return {
        kind: 'cimd',
        name: typeof doc.client_name === 'string' ? doc.client_name : null,
        redirectUris: Array.isArray(doc.redirect_uris)
          ? doc.redirect_uris.filter((uri) => typeof uri === 'string')
          : [],
      };
    }
    if (clientId.startsWith('dcr_')) {
      const client = await describeClient(env.USER_POOL_ID, clientId);
      return {
        kind: 'dcr',
        name: client.ClientName ?? null,
        redirectUris: client.CallbackURLs ?? [],
      };
    }
    return { kind: 'registered' };
  }

  async function authorize(event, env) {
    const query = event.rawQueryString ?? '';
    const params = new URLSearchParams(query);
    const clientId = params.get('client_id');
    const redirectUri = params.get('redirect_uri');
    if (params.get('response_type') !== 'code' || !clientId || !redirectUri) {
      record({ step: 'authorize', outcome: 'bad_request', clientId });
      return message(400, 'Invalid request', 'The authorization request is incomplete.');
    }
    const context = { clientId, redirectHost: safeHost(redirectUri) };

    let client;
    try {
      client = await lookupClient(clientId, env);
    } catch (error) {
      record({ step: 'authorize', outcome: 'client_error', reason: error.message, ...context });
      return message(400, 'Client not available', 'The MCP client could not be identified.');
    }
    if (client.kind === 'registered') {
      // Clients that you register yourself need no consent; the trigger doesn't check them.
      record({ step: 'authorize', outcome: 'forward_registered', ...context });
      return redirect(`${env.LOGIN_BASE_URL}/oauth2/authorize?${query}`);
    }
    if (client.kind === 'not_accepted') {
      record({ step: 'authorize', outcome: 'not_accepted', ...context });
      return message(400, 'Client not accepted', 'This server does not accept this MCP client.');
    }
    if (!redirectUriAllowed(client.redirectUris, redirectUri)) {
      record({ step: 'authorize', outcome: 'redirect_mismatch', ...context });
      return message(400, 'Invalid request', 'The redirect URI is not registered for this client.');
    }
    // Policy check: beyond being registered, the redirect URI must pass the allowlist policy.
    // Loopback http URIs always pass; https URIs require the host to be on the trusted list.
    if (
      !isAllowedRedirectUri(
        redirectUri,
        JSON.parse(env.EXTRA_REDIRECT_URIS ?? '[]'),
        JSON.parse(env.TRUSTED_REDIRECT_HOSTS ?? '[]'),
      )
    ) {
      record({ step: 'authorize', outcome: 'redirect_not_allowed', ...context });
      return message(
        400,
        'Invalid request',
        'This server does not accept the redirect URI of this client.',
      );
    }
    const scopes = (params.get('scope') ?? '').split(' ').filter(Boolean);
    if (scopes.length === 0) {
      record({ step: 'authorize', outcome: 'no_scope', ...context });
      return message(400, 'Invalid request', 'The client did not request any scopes.');
    }

    const id = random(18);
    const state = random(16);
    const verifier = random(32);
    await store.putPending(id, {
      state,
      verifier,
      query,
      clientId,
      kind: client.kind,
      clientName: client.name,
      redirectUri,
      scopes,
      expiresAt: nowSeconds() + PENDING_TTL_SECONDS,
    });
    const signIn = new URLSearchParams({
      response_type: 'code',
      client_id: env.CLIENT_ID,
      redirect_uri: `${env.ORIGIN}${CALLBACK_PATH}`,
      scope: 'openid email',
      state,
      code_challenge: b64url(crypto.createHash('sha256').update(verifier).digest()),
      code_challenge_method: 'S256',
    });
    record({ step: 'authorize', outcome: 'sign_in', ...context });
    return redirect(`${env.LOGIN_BASE_URL}/oauth2/authorize?${signIn}`, [
      txnCookie(id, PENDING_TTL_SECONDS),
    ]);
  }

  async function signInUser(code, verifier, env) {
    ownSecret ??= (await describeClient(env.USER_POOL_ID, env.CLIENT_ID)).ClientSecret;
    if (!ownSecret) throw new Error('gate client has no secret');
    const response = await fetchImpl(`${env.LOGIN_BASE_URL}/oauth2/token`, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        authorization: `Basic ${Buffer.from(`${env.CLIENT_ID}:${ownSecret}`).toString('base64')}`,
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: `${env.ORIGIN}${CALLBACK_PATH}`,
        code_verifier: verifier,
      }).toString(),
    });
    if (!response.ok) throw new Error(`token endpoint returned ${response.status}`);
    const idToken = (await response.json()).id_token;
    // The ID token comes straight from the token endpoint over TLS with client authentication,
    // so its signature check may be skipped (OpenID Connect Core 3.1.3.7); the claims are not.
    const claims = JSON.parse(Buffer.from(String(idToken).split('.')[1] ?? '', 'base64url'));
    if (
      claims.iss !== env.ISSUER ||
      claims.aud !== env.CLIENT_ID ||
      claims.token_use !== 'id' ||
      !(claims.exp > nowSeconds()) ||
      !claims.sub
    ) {
      throw new Error('ID token claims do not match');
    }
    return { sub: claims.sub, email: typeof claims.email === 'string' ? claims.email : undefined };
  }

  function consentPage(pending, env) {
    const formAction = `'self' ${env.LOGIN_BASE_URL} ${new URL(pending.redirectUri).origin}`;
    return html(
      200,
      renderConsentPage({ ...pending, decisionPath: DECISION_PATH }),
      [],
      formAction,
    );
  }

  async function callback(event, env) {
    const params = new URLSearchParams(event.rawQueryString ?? '');
    const id = readCookie(event, TXN_COOKIE);
    const pending = id ? await store.getPending(id) : undefined;
    if (!pending || !(pending.expiresAt > nowSeconds())) {
      record({ step: 'callback', outcome: 'no_transaction' });
      return message(
        400,
        'Sign-in expired',
        'Start the sign-in again from your MCP client.',
        CLEAR_COOKIE,
      );
    }
    const context = { clientId: pending.clientId, redirectHost: safeHost(pending.redirectUri) };
    if (params.get('error')) {
      record({
        step: 'callback',
        outcome: 'sign_in_error',
        error: params.get('error'),
        ...context,
      });
      return message(400, 'Sign-in failed', params.get('error'), CLEAR_COOKIE);
    }
    if (!params.get('code') || !safeEqual(params.get('state'), pending.state)) {
      record({ step: 'callback', outcome: 'state_mismatch', ...context });
      return message(
        400,
        'Sign-in failed',
        'The sign-in response does not match this browser.',
        CLEAR_COOKIE,
      );
    }
    if (pending.sub) {
      // A reload of the consent page: the code was used already, show the same page again.
      return consentPage(pending, env);
    }

    let user;
    try {
      user = await signInUser(params.get('code'), pending.verifier, env);
    } catch (error) {
      record({ step: 'callback', outcome: 'token_error', reason: error.message, ...context });
      return message(502, 'Sign-in failed', 'The sign-in could not be completed.', CLEAR_COOKIE);
    }

    const host = consentHost(pending.redirectUri);
    const granted = new Set(
      (await store.getConsents(user.sub, pending.clientId))
        .filter((c) => c.redirectHost === host)
        .filter((c) => c.expiresAt === undefined || c.expiresAt > nowSeconds())
        .map((c) => c.scope),
    );
    if (pending.scopes.every((scope) => granted.has(scope))) {
      await store.takePending(id);
      record({ step: 'callback', outcome: 'consented_before', sub: user.sub, ...context });
      return redirect(`${env.LOGIN_BASE_URL}/oauth2/authorize?${pending.query}`, CLEAR_COOKIE);
    }

    const shown = { ...pending, sub: user.sub, email: user.email, csrf: random(24) };
    await store.putPending(id, shown);
    record({ step: 'callback', outcome: 'consent_page', sub: user.sub, ...context });
    return consentPage(shown, env);
  }

  async function decision(event, env) {
    // A form on the gate's own page; browsers send Origin on every POST.
    if (event.headers?.origin !== env.ORIGIN) {
      record({ step: 'decision', outcome: 'bad_origin', origin: event.headers?.origin ?? null });
      return message(403, 'Forbidden', 'This request did not come from the consent page.');
    }
    const body = event.isBase64Encoded
      ? Buffer.from(event.body ?? '', 'base64').toString('utf8')
      : (event.body ?? '');
    const form = new URLSearchParams(body);
    const id = readCookie(event, TXN_COOKIE);
    // Taking the pending sign-in makes every decision single-use.
    const pending = id ? await store.takePending(id) : undefined;
    if (!pending?.sub || !(pending.expiresAt > nowSeconds())) {
      record({ step: 'decision', outcome: 'no_transaction' });
      return message(
        400,
        'Sign-in expired',
        'Start the sign-in again from your MCP client.',
        CLEAR_COOKIE,
      );
    }
    const context = {
      sub: pending.sub,
      clientId: pending.clientId,
      redirectHost: safeHost(pending.redirectUri),
    };
    if (!safeEqual(form.get('csrf'), pending.csrf)) {
      record({ step: 'decision', outcome: 'csrf_mismatch', ...context });
      return message(
        400,
        'Invalid request',
        'Start the sign-in again from your MCP client.',
        CLEAR_COOKIE,
      );
    }

    if (form.get('decision') === 'allow') {
      const days = Number(env.CONSENT_TTL_DAYS || 0);
      const grantedAt = nowSeconds();
      await store.putConsents(
        pending.sub,
        pending.clientId,
        pending.scopes.map((scope) => ({
          scope,
          redirectHost: consentHost(pending.redirectUri),
          clientName: pending.clientName ?? undefined,
          grantedAt,
          expiresAt: days > 0 ? grantedAt + days * 86400 : undefined,
        })),
      );
      record({ step: 'decision', outcome: 'allowed', scopes: pending.scopes, ...context });
      return redirect(`${env.LOGIN_BASE_URL}/oauth2/authorize?${pending.query}`, CLEAR_COOKIE, 303);
    }
    if (form.get('decision') === 'deny') {
      // RFC 6749 4.1.2.1: the error goes to the client's (checked) redirect URI with its state.
      const target = new URL(pending.redirectUri);
      target.searchParams.set('error', 'access_denied');
      const state = new URLSearchParams(pending.query).get('state');
      if (state) target.searchParams.set('state', state);
      record({ step: 'decision', outcome: 'denied', ...context });
      return redirect(target.toString(), CLEAR_COOKIE, 303);
    }
    record({ step: 'decision', outcome: 'bad_request', ...context });
    return message(400, 'Invalid request', 'Choose Allow or Deny.', CLEAR_COOKIE);
  }

  return async function handler(event) {
    const env = process.env;
    let fromCloudFront;
    try {
      fromCloudFront = safeEqual(event?.headers?.[ORIGIN_SECRET_HEADER], await getOriginSecret());
    } catch (error) {
      record({ step: 'origin', outcome: 'secret_error', reason: error.message });
      return message(503, 'Unavailable', 'The consent page is not available right now.');
    }
    if (!fromCloudFront) {
      record({ step: 'origin', outcome: 'forbidden' });
      return message(403, 'Forbidden', 'Use the MCP server address.');
    }
    const method = event?.requestContext?.http?.method ?? 'GET';
    const route = `${method} ${event?.rawPath}`;
    try {
      switch (route) {
        case `GET ${AUTHORIZE_PATH}`:
          return await authorize(event, env);
        case `GET ${CALLBACK_PATH}`:
          return await callback(event, env);
        case `POST ${DECISION_PATH}`:
          return await decision(event, env);
        default:
          return message(404, 'Not found', 'Unknown path.');
      }
    } catch (error) {
      record({ step: 'error', outcome: 'failed', route, reason: error.message });
      return message(500, 'Something went wrong', 'Start the sign-in again from your MCP client.');
    }
  };
}

function safeHost(uri) {
  try {
    return new URL(uri).host;
  } catch {
    return null;
  }
}

/** Handler wired to the real AWS SDK and fetch; used by the Lambda runtime. */
export const handler = createHandler();
