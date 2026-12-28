// Pre token generation trigger for the DCR guard. For every token issuance in the user pool,
// clients whose ID starts with dcr_ are checked: their callback URLs must all be on the allowlist.
// If not, or if the describe call fails, the trigger throws and Cognito refuses the token (fail
// closed). Clients that are not dcr_ return immediately without any I/O.
//
// The trigger caches only the boolean decision per client ID for 5 minutes in module scope;
// it never caches or logs the describe response, which contains the client secret of confidential
// clients. It logs exactly one JSON line per invocation: clientId, decision and cached; consent
// gate decisions also carry reason, sub and triggerSource; for dcr_ clients that passed the
// consent check, the DCR guard's line carries consent: true, sub and triggerSource.
//
// With the consent gate (context key consentGate), the trigger also refuses tokens to clients that
// you don't register yourself (CIMD clients, whose client ID is an HTTPS URL, and dcr_ clients)
// unless the consent table holds an unexpired record for the user, the client and every scope of
// the token. The gate writes these records when the user allows access. No consent result is
// cached, so a revoked consent takes effect at the next token, including refreshes.
//
// Environment: EXTRA_REDIRECT_URIS – JSON array of additional exact redirect URIs to allow
//              (default []).
//              TRUSTED_REDIRECT_HOSTS – JSON array of trusted hosts (e.g. ["app.example.com"])
//              on which dcr_ clients may use https redirect URIs, with any path (default []).
//              CONSENT_PROBE – 'true' logs one extra line per invocation for every client:
//              triggerSource, clientId, sub, request.scopes and the key names of callerContext
//              and request (default off). For the consent gate experiment; no attribute values
//              except sub.
//              CONSENT_MODE – 'enforce' turns the consent check on (default off).
//              CONSENT_TABLE – name of the consent table; partition key pk = sub, sort key
//              sk = '<clientId> <scope>', optional expiresAt in epoch seconds.
//              CONSENT_MESSAGE – error text for a refusal (default 'Consent required'); Cognito
//              passes it to the MCP client in the token error.
import { allCallbacksAllowed } from './allowlist.mjs';

/** Sort key of a consent record; the consent gate writes the same format. */
export function consentSortKey(clientId, scope) {
  return `${clientId} ${scope}`;
}

const CACHE_TTL_MS = 5 * 60 * 1000;

// Load the SDK and create the client during the Lambda INIT phase, not in the first
// invocation: on a small function, the import and the first TLS connection took longer than
// the function timeout (T16). Outside Lambda (unit tests) the SDK is not installed; the
// promise then resolves to null and tests inject describeClient instead.
const sdkReady = import('@aws-sdk/client-cognito-identity-provider')
  .then((sdk) => ({
    sdk,
    client: new sdk.CognitoIdentityProviderClient({
      // One attempt that fits the 4-second function timeout; Cognito waits 5 seconds.
      requestHandler: { connectionTimeout: 1000, requestTimeout: 2500 },
      maxAttempts: 1,
    }),
  }))
  .catch(() => null);

// The DynamoDB client exists only with the consent gate; same INIT-phase reasoning as above.
const dynamoReady = process.env.CONSENT_TABLE
  ? import('@aws-sdk/client-dynamodb')
      .then((sdk) => ({
        sdk,
        client: new sdk.DynamoDBClient({
          requestHandler: { connectionTimeout: 1000, requestTimeout: 1500 },
          maxAttempts: 1,
        }),
      }))
      .catch(() => null)
  : Promise.resolve(null);

/** Returns the consent records of sub for clientId as [{ scope, expiresAt? }]. */
async function defaultQueryConsents(sub, clientId) {
  const ready = await dynamoReady;
  if (!ready) throw new Error('DynamoDB client not available');
  const { sdk, client } = ready;
  const prefix = consentSortKey(clientId, '');
  const records = [];
  let startKey;
  do {
    const response = await client.send(
      new sdk.QueryCommand({
        TableName: process.env.CONSENT_TABLE,
        KeyConditionExpression: 'pk = :sub AND begins_with(sk, :prefix)',
        ExpressionAttributeValues: { ':sub': { S: sub }, ':prefix': { S: prefix } },
        ProjectionExpression: 'sk, expiresAt',
        ExclusiveStartKey: startKey,
      }),
    );
    for (const item of response.Items ?? []) {
      records.push({
        scope: item.sk.S.slice(prefix.length),
        expiresAt: item.expiresAt?.N === undefined ? undefined : Number(item.expiresAt.N),
      });
    }
    startKey = response.LastEvaluatedKey;
  } while (startKey);
  return records;
}

async function defaultDescribeClient(userPoolId, clientId) {
  const ready = await sdkReady;
  if (!ready) throw new Error('AWS SDK not available');
  const { sdk, client } = ready;
  const response = await client.send(
    new sdk.DescribeUserPoolClientCommand({ UserPoolId: userPoolId, ClientId: clientId }),
  );
  return response.UserPoolClient ?? {};
}

/**
 * Creates the pre token generation handler with injectable dependencies for testing.
 *
 * @param {object} [deps]
 * @param {function} [deps.describeClient] - (userPoolId, clientId) => { CallbackURLs? }
 * @param {function} [deps.queryConsents] - (sub, clientId) => [{ scope, expiresAt? }]
 * @param {function} [deps.now] - () => number, current time in ms
 * @param {function} [deps.log] - (message: string) => void
 */
export function createHandler({
  describeClient = defaultDescribeClient,
  queryConsents = defaultQueryConsents,
  now = () => Date.now(),
  log = (msg) => console.log(msg),
} = {}) {
  /** Decision cache: clientId -> { allowed: boolean, expiresAt: number } */
  const decisionCache = new Map();

  // One JSON line per invocation. A refusal by decision also carries the metric RefusedTokens in
  // CloudWatch embedded metric format, so that the error alarm can subtract refusals from the
  // Lambda Errors metric: a refused attack is not a failure of the guard. A failed describe call
  // refuses too, but counts only as an error.
  const record = (clientId, decision, cached, refusedByDecision = false, extra = {}) => {
    const line = { clientId, decision, cached, ...extra };
    const namespace = process.env.METRIC_NAMESPACE;
    if (refusedByDecision && namespace) {
      Object.assign(line, {
        _aws: {
          Timestamp: now(),
          CloudWatchMetrics: [
            {
              Namespace: namespace,
              Dimensions: [[]],
              Metrics: [{ Name: 'RefusedTokens', Unit: 'Count' }],
            },
          ],
        },
        RefusedTokens: 1,
      });
    }
    log(JSON.stringify(line));
  };

  return async function handler(event) {
    const clientId = event?.callerContext?.clientId ?? '';
    const sub = event?.request?.userAttributes?.sub ?? null;
    const triggerSource = event?.triggerSource ?? null;

    // Consent check (consent gate) and probe: both are off unless their variables are set.
    let consent;
    try {
      consent = await checkConsent(event, clientId, queryConsents, now);
    } catch {
      // Fail closed: a failed lookup refuses, and counts as an error, not as a refusal.
      record(clientId, false, false, false, { reason: 'consent_error', sub, triggerSource });
      throw new Error(process.env.CONSENT_MESSAGE || 'Consent required');
    }
    if (process.env.CONSENT_PROBE === 'true') {
      log(
        JSON.stringify({
          probe: 'consent',
          triggerSource: event?.triggerSource ?? null,
          clientId,
          sub: event?.request?.userAttributes?.sub ?? null,
          callerContextKeys: Object.keys(event?.callerContext ?? {}).sort(),
          requestKeys: Object.keys(event?.request ?? {}).sort(),
          scopes: Array.isArray(event?.request?.scopes) ? event.request.scopes : null,
          consent,
        }),
      );
    }
    if (consent === false) {
      record(clientId, false, false, true, { reason: 'consent', sub, triggerSource });
      throw new Error(process.env.CONSENT_MESSAGE || 'Consent required');
    }

    // Non-dcr_ clients (CIMD clients with an HTTPS URL as ID) pass through immediately.
    if (!clientId.startsWith('dcr_')) {
      if (consent === true) {
        record(clientId, true, false, false, { reason: 'consent', sub, triggerSource });
      }
      return event;
    }

    const extraExactUris = JSON.parse(process.env.EXTRA_REDIRECT_URIS ?? '[]');
    const trustedHosts = JSON.parse(process.env.TRUSTED_REDIRECT_HOSTS ?? '[]');
    const userPoolId = event.userPoolId;
    const consentExtra = consent === true ? { consent: true, sub, triggerSource } : {};

    // Check cache first.
    const cached = decisionCache.get(clientId);
    if (cached !== undefined && now() < cached.expiresAt) {
      record(clientId, cached.allowed, true, !cached.allowed, consentExtra);
      if (!cached.allowed) throw new Error('Client not allowed');
      return event;
    }

    // Call Cognito; fail closed on any error.
    let allowed;
    try {
      const clientInfo = await describeClient(userPoolId, clientId);
      allowed = allCallbacksAllowed(clientInfo.CallbackURLs ?? [], extraExactUris, trustedHosts);
    } catch {
      record(clientId, false, false, false, consentExtra);
      throw new Error('Client not allowed');
    }

    decisionCache.set(clientId, { allowed, expiresAt: now() + CACHE_TTL_MS });
    record(clientId, allowed, false, !allowed, consentExtra);

    if (!allowed) throw new Error('Client not allowed');
    return event;
  };
}

/**
 * Returns null when the consent check doesn't apply (CONSENT_MODE not 'enforce', or a client
 * that you register yourself), true when every scope of the token has an unexpired consent record
 * for the user and the client, else false. A token without sub or without scopes is refused.
 * Throws when the lookup fails; the caller refuses then too.
 */
async function checkConsent(event, clientId, queryConsents, now) {
  if (process.env.CONSENT_MODE !== 'enforce') return null;
  if (!clientId.startsWith('https://') && !clientId.startsWith('dcr_')) return null;
  const sub = event?.request?.userAttributes?.sub;
  const scopes = event?.request?.scopes;
  if (!sub || !Array.isArray(scopes) || scopes.length === 0) return false;
  const nowSeconds = now() / 1000;
  const valid = new Set(
    (await queryConsents(sub, clientId))
      .filter((r) => r.expiresAt === undefined || r.expiresAt > nowSeconds)
      .map((r) => r.scope),
  );
  return scopes.every((scope) => valid.has(scope));
}

/** Handler wired to the real AWS SDK; used by the Lambda runtime. */
export const handler = createHandler();
