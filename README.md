# Authenticate MCP clients with Amazon Cognito on Amazon Bedrock AgentCore Gateway

Sign in MCP clients such as Claude, Kiro and Codex with Amazon Cognito to an MCP server on Amazon Bedrock AgentCore Gateway and on AgentCore Runtime (inbound authorization). One user pool offers three registration methods side by side: pre-registered app clients, client ID metadata documents (CIMD) and open dynamic client registration (DCR), guarded so that clients without registration may use only loopback redirect URIs. CloudFront serves both MCP servers under one host:

- `https://<domainName>/mcp`: AgentCore Gateway with a request interceptor and two targets. The Lambda target `account` serves `show_profile`, which returns the claims of the caller's token. The MCP server target `rentals` serves `list_unicorns`, `rent_unicorn` and `return_unicorn`, which rent and return unicorns for the verified caller and keep the rentals in Amazon DynamoDB ([Rentals and tenant isolation](#rentals-and-tenant-isolation)), from a Python MCP server on AgentCore Runtime that accepts IAM calls from the gateway only. Clients see `account___show_profile` and `rentals___<tool>`;
- `https://<domainName>/runtime/mcp`: the same Python MCP server on a second AgentCore Runtime, without the gateway, with Cognito inbound authorization, the same rentals and all four tools, annotated as read-only or state-changing for MCP clients.

The AWS blog post [Authenticate MCP clients with Amazon Cognito on Amazon Bedrock AgentCore Gateway](<blog post URL>) walks through the gateway route with two users and explains the settings behind it. This sample covers inbound authorization only. For calls from a tool to downstream APIs on the user's behalf, see [Delegate user access to AI agents with Amazon Cognito token exchange](https://aws.amazon.com/blogs/security/delegate-user-access-to-ai-agents-with-amazon-cognito-token-exchange/).

> **Note:** This is sample code, for non-production usage. It shows how to configure inbound authorization and is not a complete security solution. You should work with your security and legal teams to meet your organizational security, regulatory and compliance requirements before deployment. Deploying the sample creates resources in your AWS account that incur costs; see [Cleanup](#cleanup) to remove them.

## Architecture

![Unicorn Rentals: MCP clients sign in with Amazon Cognito; Amazon CloudFront, AgentCore Gateway with a request interceptor, show_profile on AWS Lambda and the rental tools on AgentCore Runtime with their rentals in Amazon DynamoDB](docs/images/unicorn-rentals-architecture.png)

The overview shows the gateway route that the blog post walks through: the agent discovers the sign-in from the MCP URL (1), signs the user in at Cognito (2) and calls the tools with the access token (3); AgentCore Gateway checks the token (4), and the request interceptor passes the verified caller to both targets (5): `account` with `show_profile` on AWS Lambda, and `rentals` with the rental tools on AgentCore Runtime, which the gateway calls with its own IAM role (see [Two targets behind the gateway](#two-targets-behind-the-gateway)). The rental tools reach their two DynamoDB tables with the tenant role, tagged with the caller's `sub` (see [Rentals and tenant isolation](#rentals-and-tenant-isolation)). Not shown: the runtime route `/runtime/mcp`, the optional consent gate (`/consent/*` with an API Gateway HTTP API, a Lambda function and a DynamoDB table), the DCR guard and AWS WAF.

The source is [`docs/images/unicorn-rentals-architecture.drawio`](docs/images/unicorn-rentals-architecture.drawio), with the AgentCore icon of draw.io 29 or later; the PNG and SVG exports use the Amazon Bedrock icon for the gateway and the runtime until they are exported again with a current draw.io.

## Repository layout

| Path                                                                 | Content                                                                                                                                                                              |
| -------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [`infra/bin/app.ts`](infra/bin/app.ts)                               | CDK app entry point: reads the context and creates the stacks                                                                                                                        |
| [`infra/lib/config.ts`](infra/lib/config.ts)                         | Context keys and their validation                                                                                                                                                    |
| [`infra/lib/app.ts`](infra/lib/app.ts)                               | `buildStacks()`: the five stacks and their references                                                                                                                                |
| [`infra/lib/certificates-stack.ts`](infra/lib/certificates-stack.ts) | ACM certificate in us-east-1                                                                                                                                                         |
| [`infra/lib/identity-stack.ts`](infra/lib/identity-stack.ts)         | Cognito user pool, resource servers, app clients, branding, managed login domain, DCR settings, CIMD policy, AWS WAF web ACL, DCR guard and alarms                                   |
| [`infra/lib/gateway-stack.ts`](infra/lib/gateway-stack.ts)           | AgentCore Gateway with JWT authorizer, request interceptor, the Lambda target `account` and the MCP server target `rentals`                                                          |
| [`infra/lib/runtime-stack.ts`](infra/lib/runtime-stack.ts)           | Two AgentCore Runtimes from the same code: JWT authorizer with the `Authorization` header allowlist (direct route), IAM only (gateway target); the rental tables and the tenant role |
| [`infra/lib/edge-stack.ts`](infra/lib/edge-stack.ts)                 | CloudFront distribution, gateway origin header and Route 53 aliases                                                                                                                  |
| [`infra/lib/edge-functions.ts`](infra/lib/edge-functions.ts)         | Runtime metadata document and CloudFront Function code                                                                                                                               |
| [`infra/lambda/`](infra/lambda/)                                     | Request interceptor, `show_profile` Lambda, DCR guard and consent gate handlers (plain ESM; only the interceptor has a dependency, bundled with esbuild)                             |
| [`infra/test/`](infra/test/)                                         | Unit tests (vitest) for config, stacks, Lambda handlers and CloudFront Functions                                                                                                     |
| [`mcp-server/`](mcp-server/)                                         | Python MCP server for AgentCore Runtime: the tools in `main.py`, the rentals in `rentals.py` (uv, pytest, moto, ruff)                                                                |
| [`scripts/`](scripts/)                                               | Troubleshooting scripts and the test-user script                                                                                                                                     |
| [`docs/images/`](docs/images/)                                       | Architecture diagram                                                                                                                                                                 |

## Prerequisites

- Node.js 22.12 or later and npm.
- [uv](https://docs.astral.sh/uv/) for the Python MCP server. It fetches Python 3.13 if needed.
- AWS CLI v2 with credentials for the target account. `jq`, `curl`, `openssl` and `python3` for the scripts.
- The account bootstrapped for CDK in the main region **and** in `us-east-1`, where the certificate lives:

  ```bash
  npm ci
  npm run cdk -- bootstrap aws://<account>/<region> aws://<account>/us-east-1
  ```

- A **public** Route 53 hosted zone for your domain. The Claude connector connects from Anthropic's servers, so the MCP host and the login host must resolve publicly. The stacks add records to the zone; they never create one.
- For a custom login domain (`authDomainName`): Cognito requires an A record for the parent domain of the custom domain, as documented in [Using your own domain for managed login](https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-add-custom-domain.html). For `auth.example.com`, `example.com` needs an A record. In a fresh zone without one, use `cognitoDomainPrefix` instead.

## Configuration

All environment values come from CDK context; nothing environment-specific is committed. A missing or invalid key stops the synthesis with a message that names the key.

| Key                    | Required                                                  | Example              | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ---------------------- | --------------------------------------------------------- | -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `account`              | no                                                        | `111111111111`       | Target account. Default: `CDK_DEFAULT_ACCOUNT` of the current credentials                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `region`               | yes                                                       | `eu-central-1`       | Main region for Identity, Gateway, Runtime and Edge                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `domainName`           | yes                                                       | `mcp.example.com`    | Public MCP host. The MCP URLs are `https://<domainName>/mcp` and `https://<domainName>/runtime/mcp`                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `hostedZoneId`         | yes                                                       | `Z0123456789EXAMPLE` | ID of the public hosted zone                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `hostedZoneName`       | yes                                                       | `example.com`        | Name of the hosted zone; `domainName` and `authDomainName` must be in it                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `authDomainName`       | exactly one of `authDomainName` and `cognitoDomainPrefix` | `auth.example.com`   | Custom managed login domain                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `cognitoDomainPrefix`  | exactly one of `authDomainName` and `cognitoDomainPrefix` | `my-mcp-login`       | Managed login on `https://<prefix>.auth.<region>.amazoncognito.com`                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `prefix`               | no                                                        | `agentcore-auth`     | Naming prefix for stacks and resources (default `agentcore-auth`, stacks `AgentcoreAuth…`)                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `openDcr`              | no                                                        | `false`              | Open DCR and its AWS WAF web ACL (default `true`). The DCR guard stays deployed either way; see [DCR and its guard](#dcr-and-its-guard)                                                                                                                                                                                                                                                                                                                                                                              |
| `authServerMetadata`   | no                                                        | `cognito`            | Authorization server metadata mode (default `facade`). `facade`: CloudFront serves the facade's own document that lists `none` so CIMD clients choose CIMD; protected resource metadata names the MCP host. `cognito`: clients read Cognito's own document; Codex and Claude Code fall back to DCR                                                                                                                                                                                                                   |
| `alarmEmail`           | no                                                        | `ops@example.com`    | E-mail subscription for the guard's alarm topic (confirm the subscription e-mail)                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `consentGate`          | no                                                        | `true`               | Deploy the consent gate (default `false`; requires `authServerMetadata=facade`). Adds a consent page in front of managed login for CIMD and DCR clients, enforced by the pre token generation trigger. See [Consent gate](#consent-gate)                                                                                                                                                                                                                                                                             |
| `consentTtlDays`       | no                                                        | `365`                | Lifetime of a consent record in whole days, 1–3650 (requires `consentGate`). Unset: consent lasts until revoked                                                                                                                                                                                                                                                                                                                                                                                                      |
| `trustedRedirectHosts` | no                                                        | `app.example.com`    | Hosts on which DCR and CIMD clients may use `https` redirect URIs, any path. Lowercase DNS name, optionally with a non-443 port (`app.example.com:8443`); no scheme, path, wildcard or IP address. Comma-separated with `-c` or an array in `cdk.context.json`. Default: none (loopback only). Applies to the DCR guard and the consent gate. List hosts whose callback serves a single trusted party; for shared callbacks such as `https://claude.ai/api/mcp/auth_callback`, see [Connect Claude](#connect-claude) |
| `cimdClaudeConnector`  | no                                                        | `true`               | Accept the Claude connector by its published CIMD document `https://claude.ai/oauth/mcp-oauth-client-metadata` (default `false`). Needs `consentGate=true` and `claude.ai` in `trustedRedirectHosts`; the CIMD policy then holds five URLs, its maximum. See [Connect Claude](#connect-claude)                                                                                                                                                                                                                       |

Copy the example and edit it. `infra/cdk.context.json` is git-ignored:

```bash
cp infra/cdk.context.example.json infra/cdk.context.json
```

[`infra/cdk.context.example.json`](infra/cdk.context.example.json):

```json
{
  "account": "111111111111",
  "region": "eu-central-1",
  "domainName": "mcp.example.com",
  "hostedZoneId": "Z0123456789EXAMPLE",
  "hostedZoneName": "example.com",
  "authDomainName": "auth.example.com",
  "prefix": "agentcore-auth"
}
```

Alternatively, pass each key on the command line, for example `npm run cdk -- synth -c region=eu-central-1 -c domainName=mcp.example.com …`.

## Build, synth and deploy

```bash
npm ci
npm run build:mcp-server        # packages mcp-server into mcp-server/build for AgentCore Runtime
npm run cdk -- synth            # optional: writes the five templates to infra/cdk.out
npm run cdk -- deploy --all     # one deploy; CDK orders the stacks by their references
```

`npm run cdk -- …` runs the CDK CLI in `infra/`. The deploy creates these stacks:

| Stack                       | Region      | Outputs                                                                                                                                                                                                                                     |
| --------------------------- | ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `AgentcoreAuthCertificates` | `us-east-1` | `CertificateArn`                                                                                                                                                                                                                            |
| `AgentcoreAuthIdentity`     | main region | `UserPoolId`, `LoginBaseUrl`, `PreGatewayClaudeClientId`, `PreGatewayLocalClientId`, `PreRuntimeClaudeClientId`, `PreRuntimeLocalClientId`, `CimdBaseClientId`, `GuardTopicArn`; with `openDcr` also `RegistrationEndpoint` and `WebAclArn` |
| `AgentcoreAuthGateway`      | main region | `GatewayUrl` (the gateway's own URL)                                                                                                                                                                                                        |
| `AgentcoreAuthRuntime`      | main region | `RuntimeArn`, `DirectInvocationUrl` (the runtime URL without the facade), `ResourceUrl`, `RentalsRuntimeArn` (the runtime behind the gateway), `RentalsTableName`, `UnicornsTableName`, `RentalsTenantRoleArn`                              |
| `AgentcoreAuthEdge`         | main region | `GatewayMcpUrl`, `RuntimeMcpUrl`, `DistributionId`, `DistributionDomainName`                                                                                                                                                                |

To save the outputs to a file, add `--outputs-file /tmp/agentcore-auth-outputs.json` to the deploy command.

Notes from deploying the sample:

- **Bootstrap both regions.** The certificate stack lives in `us-east-1`, the other stacks in the main region; run `npx cdk bootstrap aws://<account>/<region>` for each region that has no default bootstrap yet.
- **Login domain.** With `cognitoDomainPrefix`, the authorize, token and registration endpoints are on `https://<prefix>.auth.<region>.amazoncognito.com`; Cognito's discovery document points there, and the issuer stays on `cognito-idp`. A custom `authDomainName` needs an A record on its parent domain first (see Prerequisites).
- **Tool names differ.** The gateway prefixes tools with their target name (`account___show_profile`, `rentals___list_unicorns`, …); the runtime route `/runtime/mcp` exposes them unprefixed. MCP annotations (`readOnlyHint` and others) come from the Python server: a Lambda target's tool definition has no field for them, so `account___show_profile` has none. The gateway passes the annotations of the `rentals` target on to clients: Claude Code shows `rentals___list_unicorns` as read-only (checked on 2026-12-15).
- **Runtime cold start.** The first `tools/list` after a deploy can take long enough for a client to give up. Retry; later calls answer quickly.
- **Region.** The scripts and the AWS CLI calls in this README use `AWS_REGION` or `--region`; set them explicitly if your CLI default region differs.

### Two targets behind the gateway

The gateway serves two targets behind `/mcp`. Its request interceptor verifies the user's token again with [`aws-jwt-verify`](https://github.com/awslabs/aws-jwt-verify) and writes the verified caller into the `caller` argument of every tool call, whichever target serves it.

- **`account`** (Lambda target): `show_profile`. The function reads the caller from its event.
- **`rentals`** (MCP server target): `list_unicorns`, `rent_unicorn` and `return_unicorn` from the Python server on the runtime `<prefix>_rentals` (`SERVER_MODE=gateway-target`). The gateway signs its calls with its own role (SigV4, service `bedrock-agentcore`), and the server takes the caller from the interceptor's argument.

Trusting that argument is safe only because nobody but the gateway can reach the `rentals` runtime:

- **IAM only.** The runtime has no JWT authorizer, so it accepts SigV4 calls only.
- **The gateway's role only.** The sample grants `bedrock-agentcore:InvokeAgentRuntime` on the runtime to the gateway's role, and the runtime's resource-based policy denies the action to every other principal, administrators included, whatever their identity policies allow. This is the AWS pattern [Restrict IAM (SigV4) inbound invocation to your gateway](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-oauth.html). Keep the `Deny`: without it, anyone allowed to invoke the runtime could pass any caller.
- **This gateway only.** The role's trust policy admits the AgentCore service for this account's gateway only, so nobody else can sign as the gateway.

To test the rental tools, go through the gateway; a direct invocation is refused, by design.

The gateway reads the `rentals` tools from the runtime when it creates or updates the target and serves `tools/list` from that copy. After you change the server's tools, synchronize the target; clients that are already connected keep the tool list they loaded, and a new client session shows the new descriptions:

```bash
aws bedrock-agentcore-control synchronize-gateway-targets --region <region> \
  --gateway-identifier <gateway-id> --target-id-list <rentals-target-id>
```

Upgrading a deployment that had one Lambda target `rentals`: one deploy renames that target to `account` in place and then creates the MCP server target `rentals`; CloudFormation waits for the rename because the new target depends on it. The deploy shows IAM changes for approval: the new runtime's execution role and the gateway role's new permission.

The certificate stack lives in `us-east-1`, and the Identity and Edge stacks read its ARN through `Fn::GetStackOutput` (flag `@aws-cdk/core:defaultCrossStackReferences` = `weak` in [`infra/cdk.json`](infra/cdk.json)). This form has been deployed and verified.

### Rentals and tenant isolation

The rental tools keep their state in two DynamoDB tables of the Runtime stack, which both runtimes share, so a rental through `/mcp` also shows on `/runtime/mcp`:

| Table      | Keys                                                                   | Holds                                                                  |
| ---------- | ---------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| `Rentals`  | `customer` (the caller's `sub`), `rental` (`<unicorn_id>#<rented_at>`) | Every rental of a customer, returned or not; rentals are never deleted |
| `Unicorns` | `unicorn_id`                                                           | One lock item per unicorn rented right now; no item means available    |

The catalog is fixed in [`mcp-server/src/rentals.py`](mcp-server/src/rentals.py): `u-1` Sparkle, `u-2` Nimbus, `u-3` Stardust, `u-4` Moonbeam and `u-5` Comet. A unicorn has one renter at a time: `rent_unicorn` takes its lock and records the rental in one transaction. `return_unicorn` accepts only the caller's own active rental and releases the lock in the same transaction. `list_unicorns` shows the caller's rentals, newest first, with `rented_at`, `returned_at` and `rented_via` (the token's client ID).

The verified caller decides whose rentals a tool touches, never the agent, and two layers enforce it:

- **Code.** The tools have no customer argument. The server checks the `sub` and binds it once per call (`CustomerRentals`); none of its methods takes a customer. A refusal reads the same whoever holds the unicorn (`u-1 is not available`, `you have no active rental of u-1`), and the server never reads the lock table.
- **IAM.** The runtimes' execution roles have no DynamoDB permissions. Per tool call, the server assumes `RentalsTenantRole` with the session tag `customer=<sub>`. The role's policy allows only items of `Rentals` whose partition key equals that tag (`dynamodb:LeadingKeys`), and on `Unicorns` lock writes without returned values and no read. Only the two execution roles may assume the role, and only with exactly that one tag.

The runtime logs name the tool, the mode and an outcome word such as `rented` or `not_available`, never the `sub` or the client ID. CloudTrail records each `AssumeRole` with its session tag, so the `sub` appears there.

Checked live on 2026-12-27 with two users through the gateway: Sam can neither rent nor return a unicorn that Alex holds and doesn't learn who holds it, each user lists only their own rentals, and a policy simulation of the tenant role allows a session its own partition and denies the other customer's, a request without a partition key and any read of `Unicorns`. A rental call takes about 0.2 s longer than the demo tools without a store (one `AssumeRole`, one or two DynamoDB requests).

### Scopes per tool

The `sub` decides whose rentals a tool touches; the token's scopes decide what the agent may do. Each resource server has two scopes, `rentals.read` ("View your rentals and profile") and `rentals.write` ("Rent and return unicorns"). Every app client, the CIMD base client and open DCR allow both scopes of their resource, and the facade's metadata and both 401 challenges name both, so clients request both at sign-in.

| Tools                            | Need                      |
| -------------------------------- | ------------------------- |
| `list_unicorns`, `show_profile`  | `<MCP URL>/rentals.read`  |
| `rent_unicorn`, `return_unicorn` | `<MCP URL>/rentals.write` |

Both JWT authorizers accept a token with either scope. Each tool then checks its own scope as a whole entry of the token's `scope` claim, for the resource in `RESOURCE_URL` (the runtime's URL for the direct runtime, the gateway's for the rentals runtime and the `account` Lambda), before any other work. A missing scope returns `{"error": "this tool needs the scope <full scope>"}`, logs the outcome `missing_scope` and makes no AWS call; without `RESOURCE_URL` every tool refuses. Neither scope implies the other. There is no step-up: the tool answers with an error result, not with HTTP 403 and `insufficient_scope`.

To try a read-only agent, configure `mcp-remote` as in [Connect Kiro](#connect-kiro) with only `<MCP URL>/rentals.read` (plus the identity scopes) in `--static-oauth-client-metadata`.

**Upgrading a deployment that used `items.read`.** The deploy replaces the scope in place, and the client IDs stay. Afterwards users sign in again, because their tokens carry `items.read`. A client that still asks for `items.read` gets `invalid_scope` from Cognito, so update `mcp-remote` configurations, and remove and add again MCP servers whose client registered itself through DCR, which registers a new client _(not tested: no DCR client existed in our deployment)_.

Checked live on 2026-12-27 on both routes: Claude Code with both scopes rents and returns; `mcp-remote` with the pre-registered local client and only `rentals.read` shows the profile and lists the rentals, and rent and return are refused with `missing_scope` and no `AssumeRole`.

## Create a test user

Self sign-up is off. Create a user with a verified e-mail address; Cognito e-mails the temporary password itself, and the script prints only the username and status:

```bash
AWS_REGION=<region> scripts/create-test-user.sh <UserPoolId> user@example.com
```

The user sets a new password at the first sign-in on the managed login page.

## Connect Claude

The Claude connector is a confidential client with a secret. Its callback is shared by every Claude user, so the sample accepts it only with a pre-registered client whose secret only your users enter; its DCR registrations and its CIMD identity are refused by design. The alternative without client ID and secret, CIMD behind the consent gate, follows below. Each MCP URL has its own app client, and each connector needs the client ID and the secret of the same client:

| MCP URL                               | Client ID output           |
| ------------------------------------- | -------------------------- |
| `https://mcp.example.com/mcp`         | `PreGatewayClaudeClientId` |
| `https://mcp.example.com/runtime/mcp` | `PreRuntimeClaudeClientId` |

1. In Claude, open Settings → Connectors → Add custom connector and enter the MCP URL.
2. Under _Advanced settings_, enter the client ID and the client secret. Read the secret with the AWS CLI and paste it only into Claude, never into a chat, a ticket or a file:

   ```bash
   aws cognito-idp describe-user-pool-client --region <region> \
     --user-pool-id <UserPoolId> --client-id <client-id> \
     --query UserPoolClient.ClientSecret --output text
   ```

3. Connect and sign in with the test user. `show_profile` shows the claims of your token.

If you skip step 2 and connect without client fields, Claude registers through DCR on every connection attempt. The DCR guard refuses the token because `https://claude.ai/api/mcp/auth_callback` is not a loopback URL, and Claude shows only "Authorization with \<name\> failed. You can check your credentials and permissions. If this persists, share this reference with support" with no further explanation.

**Alternative: CIMD with the consent page.** Without client ID and secret, the connector identifies itself with its published CIMD document. Its callback is shared by every Claude user, so this relies on Claude binding each sign-in to the browser and the Claude account that started it; the consent page shows the user which client asks. Tested on 2026-12-13 with Claude Desktop:

1. Deploy with `-c consentGate=true -c trustedRedirectHosts=claude.ai -c cimdClaudeConnector=true`.
2. In Claude, add a custom connector with only the MCP URL; leave the OAuth fields under _Advanced settings_ empty.
3. Connect and sign in. The consent page names the client "Claude", published by claude.ai, and the website claude.ai as destination. Choose **Allow**.
4. `show_profile` returns `client_id` equal to `https://claude.ai/oauth/mcp-oauth-client-metadata`.

After **Allow**, Claude shows its own page, "One last check": the Claude account that receives the connection, the connector name and the sign-in provider (the MCP host), with the advice to continue only if you started this in the Claude desktop app and the account is yours. The consent record then names the client "Claude" with the redirect host `claude.ai`, and the pre token generation trigger logs `reason: consent` at the code exchange.

Don't add a second connector with the same name and URL, for example to try DCR. In the test, the new connector made the first one lose its refresh token: after its access token expired, Claude asked for a new sign-in instead of refreshing (whether Claude keys the credentials by name or by URL is not verified).

## Connect Kiro

The recommended approach for Kiro is the pre-registered public client via `oauth.clientId`. Add the entry to Kiro's `mcp.json` and replace the client ID with the CDK output `PreGatewayLocalClientId` or `PreRuntimeLocalClientId`:

```json
{
  "mcpServers": {
    "agentcore-gateway": {
      "url": "https://mcp.example.com/mcp",
      "oauth": {
        "clientId": "<PreGatewayLocalClientId>"
      }
    }
  }
}
```

Cognito accepts any port on `localhost` and `127.0.0.1`, so no fixed port is needed. After sign-in, `show_profile` returns `aud` equal to the MCP URL and `scope` with both scopes of that URL, `rentals.read` and `rentals.write`.

Without `oauth.clientId`, Kiro 1.5.49 uses DCR: it registers a new public client named `kiro` with a fixed-port callback (`http://localhost:<port>/oauth/callback`) on every connection attempt, leaving old clients behind. The reaper deletes non-loopback DCR clients, but loopback ones accumulate; use `dcr-clients.sh list` and `dcr-clients.sh delete` to clean them up. Kiro keeps its authorization state per server. After a change, for example an expired token, another client ID or a recreated user pool, it may report "MCP server needs scope …, which Kiro cannot get by asking again"; choose **Re-authenticate** on the server in Kiro to sign in again.

**Alternative: `mcp-remote`**

`mcp-remote` is a public client without a secret. Cognito accepts any port on `localhost` and `127.0.0.1`, so the ports below are only examples; host and path must match. Add both entries to Kiro's `mcp.json` and replace the client IDs with the outputs `PreGatewayLocalClientId` and `PreRuntimeLocalClientId`:

```json
{
  "mcpServers": {
    "agentcore-gateway": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote@latest",
        "https://mcp.example.com/mcp",
        "3334",
        "--static-oauth-client-info",
        "{\"client_id\":\"<PreGatewayLocalClientId>\"}",
        "--static-oauth-client-metadata",
        "{\"scope\":\"openid email profile https://mcp.example.com/mcp/rentals.read https://mcp.example.com/mcp/rentals.write\",\"token_endpoint_auth_method\":\"none\"}"
      ]
    },
    "agentcore-runtime": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote@latest",
        "https://mcp.example.com/runtime/mcp",
        "3335",
        "--static-oauth-client-info",
        "{\"client_id\":\"<PreRuntimeLocalClientId>\"}",
        "--static-oauth-client-metadata",
        "{\"scope\":\"openid email profile https://mcp.example.com/runtime/mcp/rentals.read https://mcp.example.com/runtime/mcp/rentals.write\",\"token_endpoint_auth_method\":\"none\"}"
      ]
    }
  }
}
```

- `--static-oauth-client-info` passes the pre-registered client ID. Without it, `mcp-remote` registers its own client through DCR.
- `"token_endpoint_auth_method":"none"` tells `mcp-remote` to exchange the code with PKCE only, without a secret.
- `mcp-remote` caches tokens in `~/.mcp-auth/`. Deleting that directory forces a fresh sign-in.

## Connect Claude Code

Claude Code 2.1.326 reads the facade's authorization server metadata and uses CIMD with its published document. Add the MCP server:

```bash
claude mcp add --transport http <name> https://mcp.example.com/mcp
```

After sign-in, `show_profile` returns `client_id` equal to `https://claude.ai/oauth/claude-code-client-metadata`, `aud` equal to the MCP URL and `scope` with both scopes of that URL, `rentals.read` and `rentals.write`.

## Connect Codex

With the default `authServerMetadata=facade`, Codex CLI 0.171 reads the facade's authorization server metadata and uses CIMD with its per-server document derived from the MCP URL. Adding the MCP server starts the sign-in right away:

```bash
codex mcp add <name> --url https://mcp.example.com/mcp
```

After sign-in, `show_profile` returns `client_id` equal to the per-server document URL (`https://chatgpt.com/oauth/codex/<callback id>/client.json`), `aud` equal to the MCP URL and `scope` with both scopes of that URL, `rentals.read` and `rentals.write`. `codex mcp login <name>` signs in again with the same CIMD identity; it does not register a new client.

To use DCR instead, pass `--oauth-client-registration dcr`. Codex then registers a new public client named `Codex` with a callback at `http://127.0.0.1:<port>/callback/<random-id>` on every sign-in; list and delete such clients with `scripts/dcr-clients.sh`.

Known issues with Codex 0.171 (openai/codex #30460 and #31658) concern a configured client ID: Codex appends its own callback path to any client ID or callback URL it receives, which does not match the base document and results in `redirect_mismatch`. Codex's own CIMD mode uses per-server documents and is not affected by these issues.

## DCR and its guard

Managed login shows no consent screen. With open DCR, anyone can register a client with their own redirect URI, and a user who already has a managed login session can be signed in to it without a prompt. The sample therefore accepts, for clients that you don't register yourself, only loopback redirect URIs (`http` on `localhost`, `127.0.0.1` or `[::1]`, any port and path), plus `https` redirect URIs on the hosts that you list in `trustedRedirectHosts` (none by default). List only hosts whose callback serves a single party you trust; a shared hosted callback such as the Claude connector's stays on a confidential app client that you register yourself:

- **Pre token generation trigger** (`infra/lambda/dcr-guard/trigger.mjs`): refuses tokens to every `dcr_` client with another callback URL, for every trigger source, and fails closed. It runs for every token issuance in the pool, including silent sign-ins that reuse an existing managed login session (confirmed 2026-11-30); other clients pass without a call.
- **Scheduled reaper** (`reaper.mjs`, every minute): deletes such clients and emits the metrics `DcrClients`, `NewDcrClients` and `DeletedDcrClients`. It needs no CloudTrail trail.
- **Alarms** on registration volume, trigger errors and throttles, and reaper health notify the SNS topic `GuardTopicArn`.
- **AWS WAF** (only with `openDcr`): at most 100 requests per 5 minutes and IP address to `/oauth2/register`.
- **CIMD policy**: only the exact metadata URLs of Codex (base and per-server) and Claude Code, whose redirect URIs are loopback.

Cognito keeps registered clients when DCR is turned off. Before deploying with `-c openDcr=false`, delete them: `AWS_REGION=<region> scripts/dcr-clients.sh delete --all --yes <UserPoolId>`.

## Consent gate

The consent gate is an optional layer that shows users a consent page before they sign in with a CIMD or DCR client. Enable it with `-c consentGate=true` (requires `authServerMetadata=facade`). Deploy it together with the other stacks; both the Identity stack (consent table, trigger enforcement) and the Edge stack (gate Lambda, API Gateway, CloudFront behavior) change.

**How it works.** The facade's authorization server metadata names `https://<domainName>/consent/authorize` as its `authorization_endpoint`. CloudFront routes `/consent/*` to an HTTP API backed by a Lambda function (throttled to 20 requests/s, burst 40). CloudFront adds a secret origin header (stored in Secrets Manager); the function refuses direct calls with 403.

1. `GET /consent/authorize`: clients that you register yourself are forwarded straight to managed login. For a CIMD client, the gate checks the client ID against the CIMD policy and fetches the document (3 s timeout, 64 KB max, no redirects). For a `dcr_` client, the gate describes the app client. The redirect URI must be one of the client's registered URIs and pass the redirect rule (loopback `http` with any port, or `https` on a trusted host). The gate stores a pending sign-in (10 minutes, single-use cookie `__Secure-consent_txn`) and signs the user in with the gate's own confidential app client `pre-consent-gate` (scopes `openid` and `email`, PKCE). With an active managed login session, this sign-in is silent.

2. `GET /consent/callback`: the gate checks the state, exchanges the authorization code and reads the user's `sub` and email from the ID token. If the user has already allowed every requested scope for this client and redirect host, the browser continues to managed login; otherwise the gate shows the consent page.

3. `POST /consent/decision`: **Allow** stores one consent record per scope in DynamoDB and forwards the original authorize request to managed login. **Deny** redirects to the client's redirect URI with `error=access_denied` and the original `state` (RFC 6749 4.1.2.1).

**Consent records.** One record per user (`sub`) + client ID + scope, bound to the redirect host (for loopback, the host name without the port). The table is in the Identity stack: partition key `pk = sub`, sort key `sk = '<clientId> <scope>'`, optional TTL attribute `expiresAt`. The `ConsentTableName` output names the table.

**Enforcement.** The pre token generation trigger (event version V2_0) refuses tokens to CIMD and `dcr_` clients that do not have an unexpired consent record for every requested scope. The check runs at the code exchange and at every refresh. Skipping the gate does not help: a code from managed login cannot be exchanged without consent. The redirect host binding is checked in the gate only; the trigger sees the client ID but not the redirect URI. When the trigger refuses, the token endpoint returns `PreTokenGenerationV2_0 failed with error Consent required: sign in again from your MCP client through https://<domainName>.` (verified with `curl`).

Trigger logs (one JSON line per token for CIMD and `dcr_` clients when the consent check applies):

- CIMD client, consent passes: `{ clientId, decision: true, cached: false, reason: 'consent', sub, triggerSource }`
- CIMD or `dcr_` client, consent refused: `{ clientId, decision: false, cached: false, reason: 'consent', sub, triggerSource }` plus a `RefusedTokens` CloudWatch embedded metric
- Consent lookup failed: `{ clientId, decision: false, cached: false, reason: 'consent_error', sub, triggerSource }` (counts as a Lambda error, not as a refusal)
- `dcr_` client, consent passes: the DCR guard's standard line `{ clientId, decision, cached }` plus `consent: true, sub, triggerSource`

`triggerSource` distinguishes code exchange (`TokenGeneration_HostedAuth`) from refresh (`TokenGeneration_RefreshTokens`).

**Revoking consent.** Revocation takes effect at the next token issuance; the client keeps its current access token until it expires (up to 60 minutes in this sample), then the trigger refuses the refresh, and the next sign-in shows the consent page again.

Read the stack outputs to get the table name and the user pool ID:

```bash
aws cloudformation describe-stacks --region <region> \
  --stack-name <prefix>Identity \
  --query 'Stacks[0].Outputs[?OutputKey==`ConsentTableName`||OutputKey==`UserPoolId`].OutputValue'
```

```bash
# List all consent records
AWS_REGION=<region> CONSENT_TABLE=<ConsentTableName> scripts/consents.sh list

# List for a specific user (email requires the user pool ID for the lookup)
AWS_REGION=<region> CONSENT_TABLE=<ConsentTableName> USER_POOL_ID=<UserPoolId> \
  scripts/consents.sh list --user user@example.com

# Revoke all consents for a user
AWS_REGION=<region> CONSENT_TABLE=<ConsentTableName> USER_POOL_ID=<UserPoolId> \
  scripts/consents.sh revoke --user user@example.com --yes

# Revoke a specific client's consents for all users
AWS_REGION=<region> CONSENT_TABLE=<ConsentTableName> \
  scripts/consents.sh revoke --all-users --client <client-id> --yes
```

**Observed client behavior (2026-12-07, Claude Code and Codex as CIMD clients).**

- Claude Code: Allow → token issued; a second sign-in on a new loopback port requires no second consent page.
- Codex: Deny → Codex reads `access_denied` as a rejected scope, prints "OAuth provider rejected discovered scopes. Retrying without scopes…" and starts a second sign-in with the same scope; the consent page appears again. After the second Deny, Codex ends with "Error: OAuth provider returned `access_denied`". Deny stores no consent.
- Consent is per client: Codex and Claude Code each get their own consent page.

**Managing consents.** There is no self-service page for users to review or revoke their consents. List and revoke them with `scripts/consents.sh list` and `scripts/consents.sh revoke`.

**Why an HTTP API and not a Lambda function URL.** With origin access control, browsers would have to send the payload hash (`x-amz-content-sha256`) on the form POST. Without IAM auth, a function URL needs a public resource-based policy, which organization guardrails commonly remove. API Gateway invokes the function with a non-public permission.

## Troubleshooting scripts

None of the scripts prints a token or a secret.

| Script                                                                                                   | Purpose                                                                                                                                           |
| -------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`scripts/discovery-walk.sh <MCP URL>`](scripts/discovery-walk.sh)                                       | Walks the discovery chain: 401 challenge, protected resource metadata, authorization server metadata, including the DCR and CIMD fields           |
| [`scripts/probe-authorize.sh <client-id> <redirect-uri> <resource> [scope]`](scripts/probe-authorize.sh) | Sends one authorize request without signing in and shows whether Cognito accepts it. Needs `AUTH_DOMAIN` (the `LoginBaseUrl` output)              |
| [`scripts/managed-login-trail.sh [start-time]`](scripts/managed-login-trail.sh)                          | Lists managed login events from CloudTrail with their OAuth parameters. Needs `AWS_REGION`, `USER_POOL_ID` and `jq`; shows only that pool         |
| [`scripts/decode-token.sh [tokens.json]`](scripts/decode-token.sh)                                       | Decodes the cached `mcp-remote` access token locally and prints `iss`, `client_id`, `aud`, `scope`, `token_use`, `exp`                            |
| [`scripts/create-test-user.sh <user-pool-id> <email>`](scripts/create-test-user.sh)                      | Creates a test user; Cognito e-mails the temporary password                                                                                       |
| [`scripts/probe-register.sh <redirect-uri> [scope]`](scripts/probe-register.sh)                          | One open registration; prints the status and the `dcr_` client ID, never a secret. Needs `AUTH_DOMAIN`                                            |
| [`scripts/probe-code-flow.sh <client-id> <redirect-uri> <resource> [scope]`](scripts/probe-code-flow.sh) | Authorization code flow with PKCE: you sign in and paste the redirect URL; prints only the token endpoint's status and error. Needs `AUTH_DOMAIN` |
| [`scripts/dcr-clients.sh list\|delete …`](scripts/dcr-clients.sh)                                        | Lists `dcr_` clients with their callback URLs, or deletes explicit IDs or all with `--all --yes`. Needs `AWS_REGION`                              |
| [`scripts/consents.sh list\|revoke …`](scripts/consents.sh)                                              | Lists or revokes consent records from the consent gate's DynamoDB table. Needs `AWS_REGION` and `CONSENT_TABLE` (the `ConsentTableName` output)   |

### Running the scripts

`discovery-walk.sh` follows `resource_metadata` from the 401 challenge and then tries the three locations of the authorization server metadata in the order that MCP clients use. Run it against both public URLs; to compare with the behavior without the facade, run it against the stack outputs `GatewayUrl` and `DirectInvocationUrl`:

```bash
scripts/discovery-walk.sh https://mcp.example.com/mcp
scripts/discovery-walk.sh https://mcp.example.com/runtime/mcp
```

`probe-authorize.sh` sends the authorize request that an MCP client sends, with PKCE `S256` and `resource`, and reports where Cognito redirects. Nobody signs in:

```text
$ AUTH_DOMAIN=https://auth.example.com scripts/probe-authorize.sh <client-id> https://claude.ai/api/mcp/auth_callback https://mcp.example.com/mcp https://mcp.example.com/mcp/rentals.read
OK: login page
$ AUTH_DOMAIN=https://auth.example.com scripts/probe-authorize.sh <client-id> https://claude.ai/api/mcp/auth_callback https://mcp.example.com/runtime/mcp
REFUSED: custom scopes requested for resource-binding must be assigned to the resource being requested
$ AUTH_DOMAIN=https://auth.example.com scripts/probe-authorize.sh <client-id> https://unregistered.example/cb https://mcp.example.com/mcp
REFUSED (error page): error=redirect_mismatch&client_id=<client-id>
```

`managed-login-trail.sh` lists the managed login events of the last 60 minutes, or since the given start time (`AWS_REGION=<region> USER_POOL_ID=<UserPoolId> scripts/managed-login-trail.sh`). The events arrive in CloudTrail a few minutes after the request:

- `OAuth2_Authorize_GET` shows `resource`, `scope`, `redirect_uri` and the PKCE method. The status is `302` even when Cognito refuses the request: the error travels in the redirect. Replay the request with `probe-authorize.sh` to see the `error_description`.
- `login_POST` appears when the user signed in.
- `Token_POST` shows the `grant_type` and the `resource`. A status other than `200` means that the token request or the refresh failed.
- `Register_POST` appears for every open registration.

`decode-token.sh` reads the newest token cache of `mcp-remote` (`~/.mcp-auth/mcp-remote-*/*_tokens.json`) or a given file and prints only `iss`, `client_id`, `aud`, `scope`, `token_use` and `exp`. Compare `iss` with the issuer of the user pool, `client_id` with the app client that you expect, `aud` with the URL of the MCP server and `scope` with the scopes of the same resource server; `token_use` must be `access`, and `exp` must be in the future. The script doesn't validate the signature. Don't paste tokens into online decoders.

Logs:

- The request interceptor and the Lambda target `account` write to their own log groups with one-week retention. Both log names, not values: `aws logs tail /aws/lambda/<interceptor-function> --since 30m --follow`.
- Application logs of the gateway are off by default. They require a [log delivery](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/observability-configure.html), which the sample doesn't configure.
- Each AgentCore Runtime creates its own log group for the output of the MCP server: `/aws/bedrock-agentcore/runtimes/<RuntimeId>-DEFAULT`. The server logs the tool, its mode and header and claim names, never values.
- With `--debug`, `mcp-remote` writes a log of discovery, sign-in, token request and refresh to `~/.mcp-auth/`. Kiro shows the output in the **MCP Logs** channel of the **Output** panel.

## Development

```bash
npm ci
npm run typecheck          # tsc
npm run lint               # eslint and prettier --check
npm run format             # prettier --write
npm test                   # vitest: config, stacks, Lambda handlers, CloudFront Functions, scripts
npm run test:python        # ruff check, ruff format --check and pytest in mcp-server
npm run build:mcp-server   # packages the server into mcp-server/build
```

The unit tests synthesize the stacks with [`infra/cdk.context.example.json`](infra/cdk.context.example.json) and need no AWS credentials.

## Cleanup

```bash
npm run cdk -- destroy --all
```

This deletes the stacks, including the user pool and its users and both rental tables (the sample has no deletion protection). Some things stay and must be removed by hand if you no longer need them:

- the DNS validation CNAME records of the certificate in the hosted zone;
- the CDK bootstrap stacks (`CDKToolkit`) in the main region and in `us-east-1`, with their asset bucket and repository;
- log groups that the services create themselves, such as the runtime's.

Registered `dcr_` clients go with the user pool; the AWS WAF web ACL, the DCR guard and its topic go with the Identity stack.

## Security

This is sample code, for non-production usage. Review the configuration, the IAM permissions and the AWS WAF rules against your own requirements before you use any part of it in production.

## License

This sample code is licensed under the MIT-0 License. See the [LICENSE](LICENSE) file.
