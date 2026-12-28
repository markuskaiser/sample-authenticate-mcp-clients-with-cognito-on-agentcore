// Request interceptor of AgentCore Gateway. The gateway's JWT authorizer has already accepted the
// token; this function verifies it again with aws-jwt-verify (signature against the user pool's
// JWKS, issuer, expiry, token use) because it turns the claims into a tool argument the targets
// trust. For every verified tools/call it writes the caller into `arguments.caller`, replacing
// whatever the client sent under that name. Unverifiable tool calls get a JSON-RPC error (fail
// closed).
//
// Logs method, tool, outcome and header and claim names only, never values that identify the user
// or the token.
import { CognitoJwtVerifier } from 'aws-jwt-verify';

/** Tool argument the interceptor owns; client values under this name are replaced. */
export const CALLER_ARGUMENT = 'caller';
/** JSON-RPC error code for tool calls whose caller could not be verified. */
export const UNVERIFIED_CALLER_CODE = -32001;

const OUTPUT_VERSION = '1.0';

/**
 * Verifier for access tokens of the user pool in USER_POOL_ID, from any app client: CIMD and DCR
 * clients get client IDs that can't be listed in advance, and the gateway has already checked
 * audience and scope. It caches the pool's JWKS and fetches it again for an unknown `kid`, with a
 * back-off, so tokens with made-up key IDs can't flood Cognito.
 */
let verifier;
function callerVerifier() {
  verifier ??= CognitoJwtVerifier.create({
    userPoolId: process.env.USER_POOL_ID,
    tokenUse: 'access',
    clientId: null,
  });
  return verifier;
}

async function verify(token) {
  try {
    return { ok: true, claims: await callerVerifier().verify(token) };
  } catch (error) {
    // Only the error class: the library's messages can contain claim values.
    return { ok: false, reason: error?.constructor?.name ?? 'error' };
  }
}

function bearerToken(headers) {
  const entry = Object.entries(headers).find(([name]) => name.toLowerCase() === 'authorization');
  const value = entry?.[1];
  return typeof value === 'string' && value.startsWith('Bearer ') ? value.slice(7) : undefined;
}

export const handler = async (event) => {
  const request = event?.mcp?.gatewayRequest ?? {};
  const headers = request.headers ?? {};
  const body = request.body ?? {};
  const token = bearerToken(headers);
  const check = token ? await verify(token) : { ok: false, reason: 'no token' };
  console.log(
    JSON.stringify({
      msg: 'interceptor',
      method: body.method ?? null,
      tool: body.params?.name ?? null,
      hasToken: Boolean(token),
      verified: check.ok,
      reason: check.reason ?? null,
      headerNames: Object.keys(headers),
      claimNames: Object.keys(check.claims ?? {}),
    }),
  );

  if (body.method !== 'tools/call') {
    return {
      interceptorOutputVersion: OUTPUT_VERSION,
      mcp: { transformedGatewayRequest: { body } },
    };
  }
  if (!check.ok) {
    return {
      interceptorOutputVersion: OUTPUT_VERSION,
      mcp: {
        transformedGatewayResponse: {
          statusCode: 200,
          body: {
            jsonrpc: '2.0',
            id: body.id,
            error: { code: UNVERIFIED_CALLER_CODE, message: 'caller could not be verified' },
          },
        },
      },
    };
  }
  const { sub, client_id, aud, scope, token_use } = check.claims;
  const params = body.params ?? {};
  const transformed = {
    ...body,
    params: {
      ...params,
      arguments: {
        ...(params.arguments ?? {}),
        [CALLER_ARGUMENT]: { sub, client_id, aud, scope, token_use },
      },
    },
  };
  return {
    interceptorOutputVersion: OUTPUT_VERSION,
    mcp: { transformedGatewayRequest: { body: transformed } },
  };
};
