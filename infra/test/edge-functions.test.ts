import { runInNewContext } from 'node:vm';
import { describe, expect, it } from 'vitest';
import {
  authorizationServerMetadata,
  challengeFunctionCode,
  protectedResourceFunctionCode,
  protectedResourceMetadata,
  resourceScopes,
  staticJsonFunctionCode,
} from '../lib/edge-functions';

const ORIGIN = 'https://mcp.example.com';
const RUNTIME_URL = `${ORIGIN}/runtime/mcp`;
const ISSUER = 'https://cognito-idp.eu-central-1.amazonaws.com/eu-central-1_EXAMPLE';

interface FunctionResponse {
  statusCode: number;
  headers: Record<string, { value: string }>;
  body?: { encoding: string; data: string };
}

/** Runs CloudFront Function code in a sandbox and returns its handler's result. */
function runFunction(code: string, event: unknown): Record<string, unknown> {
  const sandbox: Record<string, unknown> = { event };
  runInNewContext(`${code}\nresult = handler(event);`, sandbox);
  return sandbox.result as Record<string, unknown>;
}

function respond(code: string, request: Record<string, unknown>): FunctionResponse {
  return runFunction(code, { request }) as unknown as FunctionResponse;
}

describe('metadata documents', () => {
  it('protected resource metadata names the resource and the Cognito issuer', () => {
    const doc = protectedResourceMetadata(RUNTIME_URL, ISSUER);
    expect(doc).toEqual({
      resource: RUNTIME_URL,
      authorization_servers: [ISSUER],
      scopes_supported: [`${RUNTIME_URL}/rentals.read`, `${RUNTIME_URL}/rentals.write`],
      bearer_methods_supported: ['header'],
    });
  });

  it('protected resource metadata uses custom scope names', () => {
    const doc = protectedResourceMetadata(RUNTIME_URL, ISSUER, ['read', 'write']);
    expect(doc.scopes_supported).toEqual([`${RUNTIME_URL}/read`, `${RUNTIME_URL}/write`]);
    expect(doc.authorization_servers).toEqual([ISSUER]);
  });
});

describe('protected resource function', () => {
  const code = protectedResourceFunctionCode([protectedResourceMetadata(RUNTIME_URL, ISSUER)]);
  const documentAt = (uri: string) =>
    JSON.parse(respond(code, { method: 'GET', uri }).body!.data) as {
      resource: string;
      scopes_supported: string[];
      authorization_servers: string[];
    };

  it('serves the runtime document at its RFC 9728 path', () => {
    expect(documentAt('/.well-known/oauth-protected-resource/runtime/mcp')).toMatchObject({
      resource: RUNTIME_URL,
      scopes_supported: [`${RUNTIME_URL}/rentals.read`, `${RUNTIME_URL}/rentals.write`],
      authorization_servers: [ISSUER],
    });
  });

  it('falls back to the first document at the root and for unknown paths', () => {
    expect(documentAt('/.well-known/oauth-protected-resource').resource).toBe(RUNTIME_URL);
    expect(documentAt('/.well-known/oauth-protected-resource/other').resource).toBe(RUNTIME_URL);
  });

  it('refuses methods other than GET and HEAD', () => {
    expect(
      respond(code, { method: 'POST', uri: '/.well-known/oauth-protected-resource/runtime/mcp' })
        .statusCode,
    ).toBe(405);
  });
});

describe('runtime route function', () => {
  const rewrite = {
    uri: '/runtimes/arn%3Aaws%3Abedrock-agentcore%3Ax/invocations',
    qualifier: 'DEFAULT',
  };
  const code = challengeFunctionCode(RUNTIME_URL, rewrite);

  it('answers requests without a token with the runtime challenge naming the Cognito path', () => {
    const response = respond(code, {
      method: 'POST',
      uri: '/runtime/mcp',
      headers: {},
      querystring: {},
    });
    expect(response.statusCode).toBe(401);
    expect(response.headers['www-authenticate']!.value).toBe(
      `Bearer error="invalid_token", scope="${RUNTIME_URL}/rentals.read ${RUNTIME_URL}/rentals.write", resource_metadata="${ORIGIN}/.well-known/oauth-protected-resource/runtime/mcp"`,
    );
    expect(JSON.parse(response.body!.data)).toMatchObject({ error: { code: -32001 } });
  });

  it('rewrites requests with a token to the invocation path with the qualifier', () => {
    const request = runFunction(code, {
      request: {
        method: 'POST',
        uri: '/runtime/mcp',
        headers: { authorization: { value: 'Bearer x' } },
        querystring: { other: { value: 'dropped' } },
      },
    });
    expect(request).toMatchObject({
      uri: rewrite.uri,
      querystring: { qualifier: { value: 'DEFAULT' } },
      headers: { authorization: { value: 'Bearer x' } },
    });
    expect(request.querystring).not.toHaveProperty('other');
  });

  it('rewrites CORS preflights without a token', () => {
    const request = runFunction(code, {
      request: { method: 'OPTIONS', uri: '/runtime/mcp', headers: {}, querystring: {} },
    });
    expect(request).toMatchObject({ uri: rewrite.uri });
  });

  it('answers other paths under /runtime/ with 404', () => {
    for (const uri of ['/runtime/other', '/runtime/mcp/extra', '/runtime/']) {
      const response = respond(code, {
        method: 'POST',
        uri,
        headers: { authorization: { value: 'Bearer x' } },
        querystring: {},
      });
      expect(response.statusCode).toBe(404);
    }
  });
});

describe('resourceScopes', () => {
  it('prefixes the resource URL to each scope name', () => {
    expect(resourceScopes(RUNTIME_URL)).toEqual([
      `${RUNTIME_URL}/rentals.read`,
      `${RUNTIME_URL}/rentals.write`,
    ]);
    expect(resourceScopes(RUNTIME_URL, ['read', 'write'])).toEqual([
      `${RUNTIME_URL}/read`,
      `${RUNTIME_URL}/write`,
    ]);
  });
});

const GATEWAY_URL = `${ORIGIN}/mcp`;
const LOGIN_BASE = 'https://auth.example.com';

describe('authorizationServerMetadata', () => {
  const baseOptions = {
    origin: ORIGIN,
    loginBaseUrl: LOGIN_BASE,
    issuerUrl: ISSUER,
    scopes: [...resourceScopes(GATEWAY_URL), ...resourceScopes(RUNTIME_URL)],
    openDcr: true,
  };

  it('sets issuer to the facade origin', () => {
    const doc = authorizationServerMetadata(baseOptions);
    expect(doc.issuer).toBe(ORIGIN);
  });

  it('points endpoints to the login base URL', () => {
    const doc = authorizationServerMetadata(baseOptions);
    expect(doc.authorization_endpoint).toBe(`${LOGIN_BASE}/oauth2/authorize`);
    expect(doc.token_endpoint).toBe(`${LOGIN_BASE}/oauth2/token`);
    expect(doc.revocation_endpoint).toBe(`${LOGIN_BASE}/oauth2/revoke`);
    expect(doc.userinfo_endpoint).toBe(`${LOGIN_BASE}/oauth2/userInfo`);
  });

  it('uses the given authorization endpoint and keeps the others at managed login', () => {
    const gate = `${ORIGIN}/consent/authorize`;
    const doc = authorizationServerMetadata({ ...baseOptions, authorizationEndpoint: gate });
    expect(doc.authorization_endpoint).toBe(gate);
    expect(doc.token_endpoint).toBe(`${LOGIN_BASE}/oauth2/token`);
  });

  it('points jwks_uri to the Cognito issuer', () => {
    const doc = authorizationServerMetadata(baseOptions);
    expect(doc.jwks_uri).toBe(`${ISSUER}/.well-known/jwks.json`);
  });

  it('sets client_id_metadata_document_supported to true', () => {
    expect(authorizationServerMetadata(baseOptions).client_id_metadata_document_supported).toBe(
      true,
    );
  });

  it('lists none in token_endpoint_auth_methods_supported', () => {
    const doc = authorizationServerMetadata(baseOptions);
    expect(doc.token_endpoint_auth_methods_supported).toEqual(
      expect.arrayContaining(['none', 'client_secret_basic', 'client_secret_post']),
    );
  });

  it('includes registration_endpoint when openDcr is true', () => {
    const doc = authorizationServerMetadata({ ...baseOptions, openDcr: true });
    expect(doc.registration_endpoint).toBe(`${LOGIN_BASE}/oauth2/register`);
  });

  it('omits registration_endpoint when openDcr is false', () => {
    const doc = authorizationServerMetadata({ ...baseOptions, openDcr: false });
    expect(doc).not.toHaveProperty('registration_endpoint');
  });

  it('includes openid, email, profile and the read and write scopes of both MCP servers', () => {
    const doc = authorizationServerMetadata(baseOptions);
    expect(doc.scopes_supported).toEqual([
      'openid',
      'email',
      'profile',
      `${GATEWAY_URL}/rentals.read`,
      `${GATEWAY_URL}/rentals.write`,
      `${RUNTIME_URL}/rentals.read`,
      `${RUNTIME_URL}/rentals.write`,
    ]);
  });

  it('includes code in response_types_supported and S256 in code_challenge_methods_supported', () => {
    const doc = authorizationServerMetadata(baseOptions);
    expect(doc.response_types_supported).toEqual(['code']);
    expect(doc.code_challenge_methods_supported).toEqual(['S256']);
    expect(doc.grant_types_supported).toEqual(
      expect.arrayContaining(['authorization_code', 'refresh_token']),
    );
  });
});

describe('staticJsonFunctionCode', () => {
  const doc = authorizationServerMetadata({
    origin: ORIGIN,
    loginBaseUrl: LOGIN_BASE,
    issuerUrl: ISSUER,
    scopes: [resourceScopes(RUNTIME_URL)[0]!],
    openDcr: false,
  });
  const code = staticJsonFunctionCode(doc);

  it('responds with the document on GET', () => {
    const response = respond(code, {
      method: 'GET',
      uri: '/.well-known/oauth-authorization-server',
    });
    expect(response.statusCode).toBe(200);
    const body = JSON.parse(response.body!.data) as Record<string, unknown>;
    expect(body.issuer).toBe(ORIGIN);
    expect(body.client_id_metadata_document_supported).toBe(true);
  });

  it('sets cache-control: no-store and content-type: application/json', () => {
    const response = respond(code, {
      method: 'GET',
      uri: '/.well-known/oauth-authorization-server',
    });
    expect(response.headers['cache-control']!.value).toBe('no-store');
    expect(response.headers['content-type']!.value).toBe('application/json');
  });

  it('refuses methods other than GET and HEAD with 405', () => {
    expect(
      respond(code, { method: 'POST', uri: '/.well-known/oauth-authorization-server' }).statusCode,
    ).toBe(405);
  });
});
