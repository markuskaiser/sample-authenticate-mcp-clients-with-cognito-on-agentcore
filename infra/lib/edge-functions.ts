// Pure generators for the discovery facade: the metadata documents and the code of the CloudFront
// Functions (viewer request, runtime 2.0). Kept free of CDK constructs so tests can run the
// generated code in a sandbox.
import { IDENTITY_SCOPES, SCOPE_NAMES } from './config';

/** Path of the protected resource metadata (RFC 9728); the resource path is appended. */
export const PROTECTED_RESOURCE_PATH = '/.well-known/oauth-protected-resource';
/** Path of the authorization server metadata (RFC 8414) for an issuer without a path. */
export const AUTHORIZATION_SERVER_PATH = '/.well-known/oauth-authorization-server';

/** Full scope strings of a resource: `<resource URL>/<scope name>`. */
export function resourceScopes(
  resourceUrl: string,
  scopeNames: readonly string[] = SCOPE_NAMES,
): string[] {
  return scopeNames.map((name) => `${resourceUrl}/${name}`);
}

/**
 * Protected resource metadata (RFC 9728) for one MCP resource. Names the Cognito issuer as
 * authorization server so that clients read Cognito's own discovery document and pick up
 * `registration_endpoint` and `client_id_metadata_document_supported` there.
 */
export function protectedResourceMetadata(
  resourceUrl: string,
  authorizationServer: string,
  scopeNames: readonly string[] = SCOPE_NAMES,
): Record<string, unknown> {
  return {
    resource: resourceUrl,
    authorization_servers: [authorizationServer],
    scopes_supported: resourceScopes(resourceUrl, scopeNames),
    bearer_methods_supported: ['header'],
  };
}

const METHOD_NOT_ALLOWED =
  "    return { statusCode: 405, statusDescription: 'Method Not Allowed', headers: { allow: { value: 'GET, HEAD' } } };";

function jsonResponseLines(bodyExpression: string): string[] {
  return [
    '  return {',
    '    statusCode: 200,',
    "    statusDescription: 'OK',",
    '    headers: {',
    "      'content-type': { value: 'application/json' },",
    "      'cache-control': { value: 'no-store' },",
    "      'access-control-allow-origin': { value: '*' },",
    '    },',
    `    body: { encoding: 'text', data: ${bodyExpression} },`,
    '  };',
  ];
}

/**
 * Function for the protected resource metadata of several MCP resources on one host. RFC 9728 puts
 * the document of `https://host/a/mcp` at `/.well-known/oauth-protected-resource/a/mcp`; the
 * first document is also served at the root and for every unknown path.
 */
export function protectedResourceFunctionCode(
  documents: readonly Record<string, unknown>[],
): string {
  const byPath = Object.fromEntries(
    documents.map((document) => [
      `${PROTECTED_RESOURCE_PATH}${new URL(String(document.resource)).pathname}`,
      JSON.stringify(document),
    ]),
  );
  return [
    `var DOCUMENTS = ${JSON.stringify(byPath)};`,
    `var FALLBACK = ${JSON.stringify(JSON.stringify(documents[0]))};`,
    'function handler(event) {',
    "  if (event.request.method !== 'GET' && event.request.method !== 'HEAD') {",
    METHOD_NOT_ALLOWED,
    '  }',
    '  var body = DOCUMENTS[event.request.uri] || FALLBACK;',
    ...jsonResponseLines('body'),
    '}',
  ].join('\n');
}

export interface AuthorizationServerMetadataOptions {
  /** Public origin of the facade, `https://<domainName>`; it is the issuer of this document. */
  readonly origin: string;
  /** Base URL of managed login (authorize, token, revoke, userInfo). */
  readonly loginBaseUrl: string;
  /** Cognito issuer, `https://cognito-idp.<region>.amazonaws.com/<pool-id>`; for `jwks_uri`. */
  readonly issuerUrl: string;
  /** Full resource scopes (`<resourceUrl>/<scopeName>`) of every MCP resource on the host. */
  readonly scopes: readonly string[];
  /** Whether to include `registration_endpoint` (D26). */
  readonly openDcr: boolean;
  /** Overrides `authorization_endpoint`, e.g. with the consent gate; default managed login. */
  readonly authorizationEndpoint?: string;
}

/**
 * Authorization server metadata (RFC 8414) for the facade. The issuer is the public origin so
 * that clients that derive the metadata location from the issuer find this document. Sign-in,
 * token and userInfo requests still go to managed login; keys stay at Cognito. The document
 * includes `none` in `token_endpoint_auth_methods_supported` and
 * `client_id_metadata_document_supported: true` so CIMD clients (Claude Code, Codex) prefer
 * CIMD over DCR (F9). `registration_endpoint` is included only when `openDcr` is true.
 */
export function authorizationServerMetadata(
  options: AuthorizationServerMetadataOptions,
): Record<string, unknown> {
  const { origin, loginBaseUrl, issuerUrl, scopes, openDcr, authorizationEndpoint } = options;
  const doc: Record<string, unknown> = {
    issuer: origin,
    authorization_endpoint: authorizationEndpoint ?? `${loginBaseUrl}/oauth2/authorize`,
    token_endpoint: `${loginBaseUrl}/oauth2/token`,
    revocation_endpoint: `${loginBaseUrl}/oauth2/revoke`,
    userinfo_endpoint: `${loginBaseUrl}/oauth2/userInfo`,
    jwks_uri: `${issuerUrl}/.well-known/jwks.json`,
    client_id_metadata_document_supported: true,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: ['none', 'client_secret_basic', 'client_secret_post'],
    scopes_supported: [...IDENTITY_SCOPES, ...scopes],
  };
  if (openDcr) {
    doc.registration_endpoint = `${loginBaseUrl}/oauth2/register`;
  }
  return doc;
}

/**
 * Function that answers with a fixed JSON document and never reaches the origin. The document is
 * embedded as a string literal.
 */
export function staticJsonFunctionCode(document: Record<string, unknown>): string {
  return [
    `var BODY = ${JSON.stringify(JSON.stringify(document))};`,
    'function handler(event) {',
    "  if (event.request.method !== 'GET' && event.request.method !== 'HEAD') {",
    METHOD_NOT_ALLOWED,
    '  }',
    ...jsonResponseLines('BODY'),
    '}',
  ].join('\n');
}

/**
 * Where the facade sends authorized requests of the runtime route: the invocation path of the
 * runtime (`/runtimes/<URL-encoded ARN>/invocations`, may be a token) and its endpoint qualifier.
 */
export interface RuntimeRewrite {
  readonly uri: string;
  readonly qualifier: string;
}

/**
 * Function that answers MCP requests without a bearer token with the 401 challenge itself,
 * pointing `resource_metadata` to the facade's document. The services' own challenge names their
 * own metadata, and CloudFront does not run viewer-response functions for origin responses with
 * status 400 or higher, so it cannot be rewritten on the way back. Requests with an
 * `Authorization` header and CORS preflights pass on; the service still checks every token.
 *
 * Only the exact resource path is served: other paths get 404, and passing requests are rewritten
 * to the runtime's invocation path with the qualifier.
 */
export function challengeFunctionCode(
  resourceUrl: string,
  rewrite: RuntimeRewrite,
  scopeNames: readonly string[] = SCOPE_NAMES,
): string {
  const { origin, pathname } = new URL(resourceUrl);
  const metadataUrl = `${origin}${PROTECTED_RESOURCE_PATH}${pathname}`;
  const scope = resourceScopes(resourceUrl, scopeNames).join(' ');
  const challenge = `Bearer error="invalid_token", scope="${scope}", resource_metadata="${metadataUrl}"`;
  const body = JSON.stringify({
    jsonrpc: '2.0',
    id: 0,
    error: { code: -32001, message: 'Missing Bearer token' },
  });
  return [
    `var CHALLENGE = ${JSON.stringify(challenge)};`,
    `var BODY = ${JSON.stringify(body)};`,
    'function handler(event) {',
    '  var request = event.request;',
    `  if (request.uri !== ${JSON.stringify(pathname)}) {`,
    "    return { statusCode: 404, statusDescription: 'Not Found' };",
    '  }',
    "  if (request.method === 'OPTIONS' || request.headers.authorization) {",
    `    request.uri = ${JSON.stringify(rewrite.uri)};`,
    `    request.querystring = { qualifier: { value: ${JSON.stringify(rewrite.qualifier)} } };`,
    '    return request;',
    '  }',
    '  return {',
    '    statusCode: 401,',
    "    statusDescription: 'Unauthorized',",
    '    headers: {',
    "      'www-authenticate': { value: CHALLENGE },",
    "      'content-type': { value: 'application/json' },",
    "      'cache-control': { value: 'no-store' },",
    '    },',
    "    body: { encoding: 'text', data: BODY },",
    '  };',
    '}',
  ].join('\n');
}
