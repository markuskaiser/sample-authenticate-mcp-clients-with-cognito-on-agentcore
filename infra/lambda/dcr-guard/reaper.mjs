// Scheduled reaper for the DCR guard. Runs every minute. Lists every app client of the user pool,
// describes each client whose ID starts with dcr_, and deletes those whose callback URLs are not
// all on the allowlist. Emits DcrClients, NewDcrClients and DeletedDcrClients as a single
// CloudWatch embedded metric format (EMF) log line.
//
// An error while listing propagates so that the Lambda Errors metric counts it. An error on one
// client is logged and the run continues; if any client failed the handler throws at the end.
//
// Environment: USER_POOL_ID       – required; the pool to inspect.
//              METRIC_NAMESPACE   – required; the CloudWatch namespace for metrics.
//              EXTRA_REDIRECT_URIS – JSON array of additional exact redirect URIs to allow
//                                   (default []).
//              TRUSTED_REDIRECT_HOSTS – JSON array of trusted hosts (e.g. ["app.example.com"])
//                                   on which dcr_ clients may use https redirect URIs, with any
//                                   path (default []).
import { allCallbacksAllowed, isAllowedRedirectUri } from './allowlist.mjs';

/** Lazily initialised real SDK client, shared across warm invocations. */
let _sdkClient;

async function sdkClient() {
  if (!_sdkClient) {
    const { CognitoIdentityProviderClient } =
      await import('@aws-sdk/client-cognito-identity-provider');
    _sdkClient = new CognitoIdentityProviderClient({});
  }
  return _sdkClient;
}

async function defaultListClients(userPoolId, nextToken) {
  const { ListUserPoolClientsCommand } = await import('@aws-sdk/client-cognito-identity-provider');
  const client = await sdkClient();
  const params = { UserPoolId: userPoolId, MaxResults: 60 };
  if (nextToken !== undefined) params.NextToken = nextToken;
  const response = await client.send(new ListUserPoolClientsCommand(params));
  return {
    clients: response.UserPoolClients ?? [],
    nextToken: response.NextToken,
  };
}

async function defaultDescribeClient(userPoolId, clientId) {
  const { DescribeUserPoolClientCommand } =
    await import('@aws-sdk/client-cognito-identity-provider');
  const client = await sdkClient();
  const response = await client.send(
    new DescribeUserPoolClientCommand({ UserPoolId: userPoolId, ClientId: clientId }),
  );
  return response.UserPoolClient ?? {};
}

async function defaultDeleteClient(userPoolId, clientId) {
  const { DeleteUserPoolClientCommand } = await import('@aws-sdk/client-cognito-identity-provider');
  const client = await sdkClient();
  await client.send(
    new DeleteUserPoolClientCommand({ UserPoolId: userPoolId, ClientId: clientId }),
  );
}

/**
 * Creates the reaper handler with injectable dependencies for testing.
 *
 * @param {object} [deps]
 * @param {function} [deps.listClients]   - (userPoolId, nextToken?) =>
 *                                          { clients: Array<{ClientId}>, nextToken?: string }
 * @param {function} [deps.describeClient] - (userPoolId, clientId) =>
 *                                          { CallbackURLs?: string[], CreationDate?: Date }
 * @param {function} [deps.deleteClient]  - (userPoolId, clientId) => void
 * @param {function} [deps.now]           - () => number, current time in ms
 * @param {function} [deps.log]           - (message: string) => void
 */
export function createHandler({
  listClients = defaultListClients,
  describeClient = defaultDescribeClient,
  deleteClient = defaultDeleteClient,
  now = () => Date.now(),
  log = (msg) => console.log(msg),
} = {}) {
  return async function handler() {
    const userPoolId = process.env.USER_POOL_ID;
    const metricNamespace = process.env.METRIC_NAMESPACE;
    const extraExactUris = JSON.parse(process.env.EXTRA_REDIRECT_URIS ?? '[]');
    const trustedHosts = JSON.parse(process.env.TRUSTED_REDIRECT_HOSTS ?? '[]');

    const runStartedAt = now();
    const newClientWindowStart = runStartedAt - 60_000;

    // Paginate through all app clients.
    const allClients = [];
    let nextToken;
    do {
      const result = await listClients(userPoolId, nextToken);
      allClients.push(...result.clients);
      nextToken = result.nextToken;
    } while (nextToken !== undefined);

    let dcrClients = 0;
    let newDcrClients = 0;
    let deletedDcrClients = 0;
    const failedClientIds = [];

    for (const clientEntry of allClients) {
      const clientId = clientEntry.ClientId;
      if (!clientId.startsWith('dcr_')) continue;

      dcrClients++;

      try {
        const clientInfo = await describeClient(userPoolId, clientId);
        const callbackUrls = clientInfo.CallbackURLs ?? [];
        const creationDate = clientInfo.CreationDate;

        if (creationDate instanceof Date && creationDate.getTime() >= newClientWindowStart) {
          newDcrClients++;
        }

        if (!allCallbacksAllowed(callbackUrls, extraExactUris, trustedHosts)) {
          const refusedUris = callbackUrls.filter(
            (u) => !isAllowedRedirectUri(u, extraExactUris, trustedHosts),
          );
          await deleteClient(userPoolId, clientId);
          deletedDcrClients++;
          log(JSON.stringify({ clientId, refusedUris }));
        }
      } catch (err) {
        failedClientIds.push(clientId);
        log(JSON.stringify({ clientId, error: String(err) }));
      }
    }

    // Emit all three metrics in a single EMF log line.
    log(
      JSON.stringify({
        _aws: {
          Timestamp: runStartedAt,
          CloudWatchMetrics: [
            {
              Namespace: metricNamespace,
              Dimensions: [[]],
              Metrics: [
                { Name: 'DcrClients', Unit: 'Count' },
                { Name: 'NewDcrClients', Unit: 'Count' },
                { Name: 'DeletedDcrClients', Unit: 'Count' },
              ],
            },
          ],
        },
        DcrClients: dcrClients,
        NewDcrClients: newDcrClients,
        DeletedDcrClients: deletedDcrClients,
      }),
    );

    if (failedClientIds.length > 0) {
      throw new Error(
        `Reaper failed on ${failedClientIds.length} client(s): ${failedClientIds.join(', ')}`,
      );
    }
  };
}

/** Handler wired to the real AWS SDK; used by the Lambda runtime. */
export const handler = createHandler();
