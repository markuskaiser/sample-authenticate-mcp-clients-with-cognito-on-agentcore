import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { SimpleFetcher } from 'aws-jwt-verify/https';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { handler } from '../lambda/interceptor/index.mjs';

const POOL_ID = 'eu-central-1_EXAMPLE';
const ISSUER = `https://cognito-idp.eu-central-1.amazonaws.com/${POOL_ID}`;
const KID = 'test-key';
const RESOURCE = 'https://mcp.example.com/mcp';

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const other = generateKeyPairSync('rsa', { modulusLength: 2048 });
const JWKS = { keys: [{ ...publicKey.export({ format: 'jwk' }), kid: KID, alg: 'RS256' }] };
/** The JWKS response body as aws-jwt-verify's fetcher returns it. */
const JWKS_BODY = new TextEncoder().encode(JSON.stringify(JWKS)).buffer;

interface InterceptorResult {
  interceptorOutputVersion: string;
  mcp: {
    transformedGatewayRequest?: { body: Record<string, unknown> };
    transformedGatewayResponse?: {
      statusCode: number;
      body: { jsonrpc: string; id: unknown; error: { code: number; message: string } };
    };
  };
}

const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');

function token(
  claims: Record<string, unknown> = {},
  { key = privateKey, kid = KID }: { key?: KeyObject; kid?: string } = {},
): string {
  const payload = {
    iss: ISSUER,
    sub: 'user-sub',
    client_id: 'client-1',
    aud: RESOURCE,
    scope: `${RESOURCE}/rentals.read`,
    token_use: 'access',
    exp: Math.floor(Date.now() / 1000) + 600,
    ...claims,
  };
  const signingInput = `${encode({ alg: 'RS256', kid })}.${encode(payload)}`;
  const signature = sign('RSA-SHA256', Buffer.from(signingInput), key).toString('base64url');
  return `${signingInput}.${signature}`;
}

function event(headers: Record<string, string>, body: Record<string, unknown>) {
  return { mcp: { gatewayRequest: { headers, body } } };
}

function toolCall(args: Record<string, unknown> = {}) {
  return {
    jsonrpc: '2.0',
    id: 7,
    method: 'tools/call',
    params: { name: 'account___show_profile', arguments: args },
  };
}

async function intercept(headers: Record<string, string>, body: Record<string, unknown>) {
  return (await handler(event(headers, body))) as InterceptorResult;
}

function expectRejected(result: InterceptorResult) {
  expect(result.mcp.transformedGatewayRequest).toBeUndefined();
  expect(result.mcp.transformedGatewayResponse).toEqual({
    statusCode: 200,
    body: {
      jsonrpc: '2.0',
      id: 7,
      error: { code: -32001, message: 'caller could not be verified' },
    },
  });
}

let log: { mock: { calls: unknown[][] } };
let fetchJwks: { mock: { calls: unknown[][] } };

const logged = () => log.mock.calls.map((call) => call.map(String).join(' ')).join('\n');

beforeEach(() => {
  vi.stubEnv('USER_POOL_ID', POOL_ID);
  // aws-jwt-verify fetches the JWKS with its own HTTPS client; no request leaves the test.
  fetchJwks = vi.spyOn(SimpleFetcher.prototype, 'fetch').mockResolvedValue(JWKS_BODY);
  log = vi.spyOn(console, 'log').mockImplementation(() => undefined);
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe('request interceptor', () => {
  it('injects the verified caller and replaces a caller sent by the client', async () => {
    const jwt = token();
    const result = await intercept(
      { Authorization: `Bearer ${jwt}` },
      toolCall({ user_id: 'someone-else', caller: { sub: 'spoofed' } }),
    );
    expect(result.interceptorOutputVersion).toBe('1.0');
    expect(result.mcp.transformedGatewayRequest?.body).toEqual({
      ...toolCall(),
      params: {
        name: 'account___show_profile',
        arguments: {
          user_id: 'someone-else',
          caller: {
            sub: 'user-sub',
            client_id: 'client-1',
            aud: RESOURCE,
            scope: `${RESOURCE}/rentals.read`,
            token_use: 'access',
          },
        },
      },
    });
    expect(logged()).toContain('"verified":true');
    expect(logged()).not.toContain(jwt);
    expect(logged()).not.toContain('user-sub');
  });

  it('passes methods other than tools/call through unchanged', async () => {
    const body = { jsonrpc: '2.0', id: 1, method: 'tools/list' };
    const result = await intercept({}, body);
    expect(result.mcp).toEqual({ transformedGatewayRequest: { body } });
  });

  it('rejects a tool call without a token', async () => {
    expectRejected(await intercept({}, toolCall()));
  });

  it('rejects a token with a bad signature', async () => {
    expectRejected(
      await intercept(
        { Authorization: `Bearer ${token({}, { key: other.privateKey })}` },
        toolCall(),
      ),
    );
  });

  it('rejects an expired token and logs only the error class', async () => {
    const exp = Math.floor(Date.now() / 1000) - 60;
    const jwt = token({ exp });
    expectRejected(await intercept({ Authorization: `Bearer ${jwt}` }, toolCall()));
    expect(logged()).toContain('"reason":"JwtExpiredError"');
    expect(logged()).not.toContain(jwt);
    expect(logged()).not.toContain('user-sub');
  });

  it('rejects a token of another issuer', async () => {
    const iss = 'https://cognito-idp.eu-central-1.amazonaws.com/eu-central-1_OTHER';
    expectRejected(await intercept({ Authorization: `Bearer ${token({ iss })}` }, toolCall()));
  });

  it('rejects an ID token', async () => {
    expectRejected(
      await intercept({ Authorization: `Bearer ${token({ token_use: 'id' })}` }, toolCall()),
    );
  });

  it('fetches the JWKS again for an unknown key and then rejects the token', async () => {
    expectRejected(
      await intercept({ Authorization: `Bearer ${token({}, { kid: 'other-key' })}` }, toolCall()),
    );
    expect(fetchJwks.mock.calls).toContainEqual([`${ISSUER}/.well-known/jwks.json`]);
  });

  it('rejects a value that is not a JWT', async () => {
    expectRejected(await intercept({ Authorization: 'Bearer not-a-jwt' }, toolCall()));
  });

  it.each(['authorization', 'AUTHORIZATION'])('reads the %s header', async (name) => {
    const result = await intercept({ [name]: `Bearer ${token()}` }, toolCall());
    expect(result.mcp.transformedGatewayRequest).toBeDefined();
  });
});
