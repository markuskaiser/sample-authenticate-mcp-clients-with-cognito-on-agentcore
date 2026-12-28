// AWS adapters of the consent gate: Cognito (client lookup, own client secret), DynamoDB (consent
// records and pending sign-ins) and Secrets Manager (the CloudFront origin secret). Tests inject
// fakes instead; outside Lambda the SDK imports fail and these adapters throw.
//
// Consent table layout (shared with the pre token generation trigger):
// - consent record: pk = <sub>, sk = '<clientId> <scope>', redirectHost, clientName, grantedAt,
//   optional expiresAt (epoch seconds; also the table's TTL attribute);
// - pending sign-in: pk = 'pending#<id>', sk = 'pending', data = JSON, expiresAt.

const sdk = (name, create) =>
  import(name).then((module) => ({ module, client: create(module) })).catch(() => null);

// Created during INIT (see the DCR guard trigger, T16).
const cognitoReady = sdk(
  '@aws-sdk/client-cognito-identity-provider',
  (m) => new m.CognitoIdentityProviderClient({ maxAttempts: 2 }),
);
const dynamoReady = sdk(
  '@aws-sdk/client-dynamodb',
  (m) => new m.DynamoDBClient({ maxAttempts: 2 }),
);
const secretsReady = sdk(
  '@aws-sdk/client-secrets-manager',
  (m) => new m.SecretsManagerClient({ maxAttempts: 2 }),
);

async function ready(promise, name) {
  const value = await promise;
  if (!value) throw new Error(`${name} SDK not available`);
  return value;
}

const PENDING_SK = 'pending';
const pendingKey = (id) => ({ pk: { S: `pending#${id}` }, sk: { S: PENDING_SK } });

/** Sort key of a consent record; the pre token generation trigger reads the same format. */
export function consentSortKey(clientId, scope) {
  return `${clientId} ${scope}`;
}

/** Returns the app client, including CallbackURLs, ClientName and (if confidential) ClientSecret. */
export async function describeClient(userPoolId, clientId) {
  const { module, client } = await ready(cognitoReady, 'Cognito');
  const response = await client.send(
    new module.DescribeUserPoolClientCommand({ UserPoolId: userPoolId, ClientId: clientId }),
  );
  return response.UserPoolClient ?? {};
}

let originSecret;
/** The value CloudFront sends in the origin secret header; read once per environment. */
export async function getOriginSecret() {
  if (originSecret) return originSecret;
  const { module, client } = await ready(secretsReady, 'Secrets Manager');
  const response = await client.send(
    new module.GetSecretValueCommand({ SecretId: process.env.ORIGIN_SECRET_ARN }),
  );
  if (!response.SecretString) throw new Error('Origin secret is empty');
  originSecret = response.SecretString;
  return originSecret;
}

export const store = {
  async getPending(id) {
    const { module, client } = await ready(dynamoReady, 'DynamoDB');
    const response = await client.send(
      new module.GetItemCommand({
        TableName: process.env.CONSENT_TABLE,
        Key: pendingKey(id),
        ConsistentRead: true,
      }),
    );
    return response.Item ? JSON.parse(response.Item.data.S) : undefined;
  },

  async putPending(id, pending) {
    const { module, client } = await ready(dynamoReady, 'DynamoDB');
    await client.send(
      new module.PutItemCommand({
        TableName: process.env.CONSENT_TABLE,
        Item: {
          ...pendingKey(id),
          data: { S: JSON.stringify(pending) },
          expiresAt: { N: String(pending.expiresAt) },
        },
      }),
    );
  },

  /** Deletes the pending sign-in and returns it, so that each one is used at most once. */
  async takePending(id) {
    const { module, client } = await ready(dynamoReady, 'DynamoDB');
    const response = await client.send(
      new module.DeleteItemCommand({
        TableName: process.env.CONSENT_TABLE,
        Key: pendingKey(id),
        ReturnValues: 'ALL_OLD',
      }),
    );
    return response.Attributes ? JSON.parse(response.Attributes.data.S) : undefined;
  },

  /** Consent records of sub for clientId as [{ scope, redirectHost, expiresAt? }]. */
  async getConsents(sub, clientId) {
    const { module, client } = await ready(dynamoReady, 'DynamoDB');
    const prefix = consentSortKey(clientId, '');
    const records = [];
    let startKey;
    do {
      const response = await client.send(
        new module.QueryCommand({
          TableName: process.env.CONSENT_TABLE,
          KeyConditionExpression: 'pk = :sub AND begins_with(sk, :prefix)',
          ExpressionAttributeValues: { ':sub': { S: sub }, ':prefix': { S: prefix } },
          ConsistentRead: true,
          ExclusiveStartKey: startKey,
        }),
      );
      for (const item of response.Items ?? []) {
        records.push({
          scope: item.sk.S.slice(prefix.length),
          redirectHost: item.redirectHost?.S,
          expiresAt: item.expiresAt?.N === undefined ? undefined : Number(item.expiresAt.N),
        });
      }
      startKey = response.LastEvaluatedKey;
    } while (startKey);
    return records;
  },

  /** Writes one consent record per scope. */
  async putConsents(sub, clientId, records) {
    const { module, client } = await ready(dynamoReady, 'DynamoDB');
    await Promise.all(
      records.map((record) =>
        client.send(
          new module.PutItemCommand({
            TableName: process.env.CONSENT_TABLE,
            Item: {
              pk: { S: sub },
              sk: { S: consentSortKey(clientId, record.scope) },
              redirectHost: { S: record.redirectHost },
              grantedAt: { N: String(record.grantedAt) },
              ...(record.clientName ? { clientName: { S: record.clientName } } : {}),
              ...(record.expiresAt === undefined
                ? {}
                : { expiresAt: { N: String(record.expiresAt) } }),
            },
          }),
        ),
      ),
    );
  },
};
