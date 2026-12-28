// CDK context configuration of the sample. Every environment value comes from context
// (infra/cdk.context.json or `-c key=value`); nothing environment-specific is committed.
// A missing or invalid key aborts synthesis with an error that names the key and an example.
import type { IConstruct } from 'constructs';

export const ACCOUNT_KEY = 'account';
export const REGION_KEY = 'region';
export const DOMAIN_NAME_KEY = 'domainName';
export const HOSTED_ZONE_ID_KEY = 'hostedZoneId';
export const HOSTED_ZONE_NAME_KEY = 'hostedZoneName';
export const AUTH_DOMAIN_NAME_KEY = 'authDomainName';
export const COGNITO_DOMAIN_PREFIX_KEY = 'cognitoDomainPrefix';
export const PREFIX_KEY = 'prefix';
/** Turn open DCR and its WAF web ACL on or off (D26). The DCR guard always stays deployed. */
export const OPEN_DCR_KEY = 'openDcr';
/** Optional e-mail address for the DCR guard alarm SNS topic subscription. */
export const ALARM_EMAIL_KEY = 'alarmEmail';
/**
 * Authorization server metadata mode (D23 alternative): `facade` serves the facade's own
 * discovery document that lists `none` so CIMD clients (Claude Code, Codex) pick CIMD over DCR;
 * `cognito` lets Cognito serve its own metadata directly (default: `facade`).
 */
export const AUTH_SERVER_METADATA_KEY = 'authServerMetadata';
/**
 * Consent gate experiment: `true` deploys the stub gate under `/consent/*` on the MCP host and
 * points the facade's `authorization_endpoint` at it (default `false`; needs `facade` mode).
 */
export const CONSENT_GATE_KEY = 'consentGate';
/** Optional lifetime of a consent in days; unset means consent lasts until revoked. */
export const CONSENT_TTL_DAYS_KEY = 'consentTtlDays';
/**
 * Optional hosts on which DCR and CIMD clients may use https redirect URIs, with any path
 * (Keycloak's trusted hosts). Default none: only loopback redirect URIs.
 */
export const TRUSTED_REDIRECT_HOSTS_KEY = 'trustedRedirectHosts';
/**
 * Opt-in: accept the Claude connector (Claude, Claude Desktop) by its published CIMD document
 * instead of only a pre-registered client. Its callback on claude.ai is shared by every Claude
 * user, so this needs the consent gate and `claude.ai` in `trustedRedirectHosts`.
 */
export const CIMD_CLAUDE_CONNECTOR_KEY = 'cimdClaudeConnector';

/** Which authorization server metadata the CloudFront facade serves. */
export type AuthServerMetadata = 'facade' | 'cognito';

/** Naming default for stacks and resources; not an environment value. */
export const DEFAULT_PREFIX = 'agentcore-auth';

/** Scope of the tools that only read: list_unicorns and show_profile. */
export const READ_SCOPE = 'rentals.read';
/** Scope of the tools that change rentals: rent_unicorn and return_unicorn. */
export const WRITE_SCOPE = 'rentals.write';
/**
 * The resource scopes of each resource server; Cognito prefixes them with the identifier. Neither
 * implies the other: each tool checks its own (mcp-server/src/main.py, lambda/tools).
 */
export const SCOPE_NAMES = [READ_SCOPE, WRITE_SCOPE] as const;
/** Scope descriptions, the texts a consent screen shows. */
export const SCOPE_DESCRIPTIONS: Record<(typeof SCOPE_NAMES)[number], string> = {
  [READ_SCOPE]: 'View your rentals and profile',
  [WRITE_SCOPE]: 'Rent and return unicorns',
};
/** OpenID Connect scopes for clients that sign in a person. */
export const IDENTITY_SCOPES = ['openid', 'email', 'profile'] as const;
/** Redirect URL of Claude connectors (claude.ai, Claude Desktop). */
export const CLAUDE_CALLBACK_URL = 'https://claude.ai/api/mcp/auth_callback';
/**
 * Loopback redirect URIs for the two public pre-registered app clients (D24).
 * Cognito accepts any port at runtime for localhost, 127.0.0.1 and [::1] (F14).
 */
export const LOOPBACK_CALLBACK_URLS = [
  'http://localhost/oauth/callback',
  'http://127.0.0.1/oauth/callback',
] as const;
/** Path of the MCP server on AgentCore Gateway behind the discovery facade. */
export const GATEWAY_PATH = '/mcp';
/** Path of the MCP server on AgentCore Runtime behind the discovery facade. */
export const RUNTIME_PATH = '/runtime/mcp';

/**
 * CIMD metadata URL for Codex (from F10).
 * Redirect URIs in this document are all loopback, so the CIMD policy accepts it (D27).
 */
export const CODEX_CIMD_URL = 'https://chatgpt.com/oauth/codex/client.json';
/**
 * CIMD metadata URL for Claude Code (from F10).
 * Redirect URIs in this document are all loopback, so the CIMD policy accepts it (D27).
 */
export const CLAUDE_CODE_CIMD_URL = 'https://claude.ai/oauth/claude-code-client-metadata';
/** CIMD document of the Claude connector; its only redirect URI is `CLAUDE_CALLBACK_URL`. */
export const CLAUDE_CONNECTOR_CIMD_URL = 'https://claude.ai/oauth/mcp-oauth-client-metadata';
/** Host of the Claude connector's callback, which `trustedRedirectHosts` has to list. */
export const CLAUDE_CALLBACK_HOST = 'claude.ai';

/**
 * WAF rate limit for `/oauth2/register`: after this many requests in 5 minutes from one IP,
 * further requests from that IP are blocked (D8). A per-IP rule counts each address separately.
 */
export const WAF_REGISTRATION_RATE_LIMIT = 100;
/** WAF evaluation window in seconds (5 minutes). */
export const WAF_EVALUATION_WINDOW_SEC = 300;
/** URI path prefix that the WAF rate-based rule scopes down to. */
export const WAF_REGISTRATION_PATH = '/oauth2/register';

/**
 * Loopback hosts that the redirect URI allowlist accepts (D25).
 * Scheme must be http; any port and path are accepted.
 */
export const LOOPBACK_HOSTS = ['localhost', '127.0.0.1', '[::1]'] as const;

/**
 * Additional redirect URIs the DCR guard allows beyond the loopback hosts (D25).
 * Default is empty; a reader who accepts hosted callbacks can add exact URIs here.
 */
export const EXTRA_REDIRECT_URIS_DEFAULT: readonly string[] = [];

/** Reserved concurrency of the pre token generation trigger to prevent throttling other functions (D29). */
export const TRIGGER_RESERVED_CONCURRENCY = 10;
/** Memory of the trigger; CPU scales with it, and 128 MB was too slow for the SDK call (T16). */
export const TRIGGER_MEMORY_MB = 1024;
/** Timeout of the trigger, below Cognito's 5-second limit per attempt. */
export const TRIGGER_TIMEOUT_SECONDS = 4;

/** CloudWatch alarm threshold: more than this many new DCR clients in one hour triggers the alarm. */
export const ALARM_NEW_DCR_CLIENTS_THRESHOLD = 50;

/** Managed login domain: a custom domain in the hosted zone or a Cognito domain prefix. */
export type LoginDomain =
  | { readonly kind: 'custom'; readonly domainName: string }
  | { readonly kind: 'prefix'; readonly prefix: string };

export interface AppConfig {
  readonly account: string;
  readonly region: string;
  /** Naming prefix, e.g. `agentcore-auth`. */
  readonly prefix: string;
  /** PascalCase form of `prefix`, used for stack names, e.g. `AgentcoreAuth`. */
  readonly stackPrefix: string;
  /** Public MCP host served by CloudFront, e.g. `mcp.example.com`. */
  readonly domainName: string;
  /** `https://<domainName>`. */
  readonly origin: string;
  /** MCP resource of the gateway route: `https://<domainName>/mcp`. */
  readonly gatewayResourceUrl: string;
  /** MCP resource of the runtime route: `https://<domainName>/runtime/mcp`. */
  readonly runtimeResourceUrl: string;
  readonly hostedZone: { readonly id: string; readonly name: string };
  readonly login: LoginDomain;
  /** Base URL of the managed login pages (authorize, token, revoke). */
  readonly loginBaseUrl: string;
  /** Whether open DCR and its WAF web ACL are deployed (D26). Default true. */
  readonly openDcr: boolean;
  /** Optional e-mail address for DCR guard alarm notifications. */
  readonly alarmEmail: string | undefined;
  /**
   * Authorization server metadata mode (D23 alternative). `facade` serves the facade's own
   * RFC 8414 document at `/.well-known/oauth-authorization-server` on the MCP host, listing
   * `none` in `token_endpoint_auth_methods_supported` so CIMD clients select CIMD over DCR.
   * `cognito` lets Cognito serve its own discovery document directly. Default: `facade`.
   */
  readonly authServerMetadata: AuthServerMetadata;
  /** Whether the consent gate is deployed. Default false; needs `facade`. */
  readonly consentGate: boolean;
  /** Lifetime of a consent in days; undefined means until revoked. Needs `consentGate`. */
  readonly consentTtlDays: number | undefined;
  /**
   * Hosts (`app.example.com`, or `app.example.com:8443` for another port than 443) on which
   * DCR and CIMD clients may use https redirect URIs. Empty by default.
   */
  readonly trustedRedirectHosts: readonly string[];
  /** Whether the CIMD policy and the consent gate accept the Claude connector's document. */
  readonly cimdClaudeConnector: boolean;
}

const REGION_PATTERN = /^[a-z]{2}(-[a-z]+)+-\d$/;
const ACCOUNT_PATTERN = /^\d{12}$/;
const HOSTED_ZONE_ID_PATTERN = /^Z[A-Z0-9]{1,31}$/;
const HOST_PATTERN =
  /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const PREFIX_PATTERN = /^[a-z][a-z0-9-]{1,22}[a-z0-9]$/;
const COGNITO_PREFIX_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
/** RFC 5322 simplified; rejects obvious non-emails during synthesis. */
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
/** Cognito rejects domain prefixes with these words; the prefix also names Cognito resources. */
const RESERVED_WORDS = ['aws', 'amazon', 'cognito'];

function isUnset(value: unknown): boolean {
  return value === undefined || value === null || value === '';
}

function missing(key: string, example: string): Error {
  return new Error(`Context ${key} is required, e.g. -c ${key}=${example}.`);
}

function invalid(key: string, expected: string, value: unknown): Error {
  return new Error(`Context ${key} must be ${expected}, got ${JSON.stringify(value)}.`);
}

function requireString(key: string, value: unknown, example: string): string {
  if (isUnset(value)) {
    throw missing(key, example);
  }
  if (typeof value !== 'string') {
    throw invalid(key, `a string such as ${example}`, value);
  }
  return value;
}

function requireMatch(key: string, value: string, pattern: RegExp, expected: string): string {
  if (!pattern.test(value)) {
    throw invalid(key, expected, value);
  }
  return value;
}

function isInZone(host: string, zoneName: string): boolean {
  return host === zoneName || host.endsWith(`.${zoneName}`);
}

function containsReservedWord(value: string): boolean {
  return RESERVED_WORDS.some((word) => value.includes(word));
}

/** `agentcore-auth` becomes `AgentcoreAuth`. */
export function toStackPrefix(prefix: string): string {
  return prefix
    .split('-')
    .filter((part) => part.length > 0)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join('');
}

function parseAccount(value: unknown): string {
  const account = isUnset(value) ? process.env.CDK_DEFAULT_ACCOUNT : value;
  if (isUnset(account)) {
    throw new Error(
      `Context ${ACCOUNT_KEY} is required when CDK_DEFAULT_ACCOUNT is not set, ` +
        `e.g. -c ${ACCOUNT_KEY}=111111111111.`,
    );
  }
  if (typeof account !== 'string' || !ACCOUNT_PATTERN.test(account)) {
    throw invalid(ACCOUNT_KEY, 'a 12-digit AWS account ID such as 111111111111', account);
  }
  return account;
}

function parsePrefix(value: unknown): string {
  if (isUnset(value)) {
    return DEFAULT_PREFIX;
  }
  const expected =
    `4 to 24 lowercase letters, digits or hyphens, starting with a letter, ` +
    `without ${RESERVED_WORDS.join(', ')} (e.g. ${DEFAULT_PREFIX})`;
  if (typeof value !== 'string' || !PREFIX_PATTERN.test(value) || containsReservedWord(value)) {
    throw invalid(PREFIX_KEY, expected, value);
  }
  return value;
}

/**
 * Parses the `openDcr` context key: accepts `true`, `false`, `"true"` and `"false"`.
 * Returns `true` when unset (D26 default).
 */
function parseOpenDcr(value: unknown): boolean {
  if (isUnset(value) || value === 'true' || value === true) {
    return true;
  }
  if (value === 'false' || value === false) {
    return false;
  }
  throw invalid(OPEN_DCR_KEY, 'true or false', value);
}

/**
 * Parses the `authServerMetadata` context key: accepts `'facade'` and `'cognito'`.
 * Returns `'facade'` when unset (D23 default).
 */
function parseAuthServerMetadata(value: unknown): AuthServerMetadata {
  if (isUnset(value) || value === 'facade') {
    return 'facade';
  }
  if (value === 'cognito') {
    return 'cognito';
  }
  throw invalid(AUTH_SERVER_METADATA_KEY, 'facade or cognito', value);
}

/**
 * Parses the `consentGate` context key: accepts `true`, `false`, `"true"` and `"false"`.
 * Returns `false` when unset.
 */
function parseConsentGate(value: unknown): boolean {
  if (isUnset(value) || value === 'false' || value === false) {
    return false;
  }
  if (value === 'true' || value === true) {
    return true;
  }
  throw invalid(CONSENT_GATE_KEY, 'true or false', value);
}

/** Parses the optional `consentTtlDays` context key: a whole number of days from 1 to 3650. */
function parseConsentTtlDays(value: unknown): number | undefined {
  if (isUnset(value)) {
    return undefined;
  }
  const days = typeof value === 'string' && /^\d+$/.test(value) ? Number(value) : value;
  if (typeof days !== 'number' || !Number.isInteger(days) || days < 1 || days > 3650) {
    throw invalid(CONSENT_TTL_DAYS_KEY, 'a whole number of days from 1 to 3650', value);
  }
  return days;
}

const IPV4_PATTERN = /^\d{1,3}(\.\d{1,3}){3}$/;

/**
 * Parses the optional `trustedRedirectHosts` context key: an array of hosts, or a comma-separated
 * string of hosts from `-c`. Each host is a lowercase DNS name with at least one dot and an
 * optional port; no scheme, path, wildcard or IP address. Returns `[]` when unset.
 */
function parseTrustedRedirectHosts(value: unknown): readonly string[] {
  if (isUnset(value)) {
    return [];
  }
  const entries = typeof value === 'string' ? value.split(',').map((entry) => entry.trim()) : value;
  const expected = 'a list of hosts such as app.example.com or app.example.com:8443';
  if (!Array.isArray(entries)) {
    throw invalid(TRUSTED_REDIRECT_HOSTS_KEY, expected, value);
  }
  for (const entry of entries) {
    const [host, port, ...rest] = typeof entry === 'string' ? entry.split(':') : [];
    const portNumber = port === undefined ? 443 : /^\d{1,5}$/.test(port) ? Number(port) : 0;
    if (
      typeof host !== 'string' ||
      rest.length > 0 ||
      !HOST_PATTERN.test(host) ||
      IPV4_PATTERN.test(host) ||
      portNumber < 1 ||
      portNumber > 65535 ||
      port === '443'
    ) {
      throw invalid(TRUSTED_REDIRECT_HOSTS_KEY, expected, entry);
    }
  }
  return [...new Set(entries as string[])];
}

/** Parses `cimdClaudeConnector`: booleans or their string forms; default false. */
function parseCimdClaudeConnector(value: unknown): boolean {
  if (isUnset(value) || value === false || value === 'false') {
    return false;
  }
  if (value === true || value === 'true') {
    return true;
  }
  throw invalid(CIMD_CLAUDE_CONNECTOR_KEY, 'true or false', value);
}

/** Parses the optional `alarmEmail` context key; validates it looks like an e-mail address. */
function parseAlarmEmail(value: unknown): string | undefined {
  if (isUnset(value)) {
    return undefined;
  }
  if (typeof value !== 'string' || !EMAIL_PATTERN.test(value)) {
    throw invalid(ALARM_EMAIL_KEY, 'an e-mail address such as ops@example.com', value);
  }
  return value;
}

function parseLogin(
  authDomainValue: unknown,
  cognitoPrefixValue: unknown,
  zoneName: string,
  domainName: string,
): LoginDomain {
  const hasCustom = !isUnset(authDomainValue);
  const hasPrefix = !isUnset(cognitoPrefixValue);
  if (hasCustom === hasPrefix) {
    throw new Error(
      `Set exactly one of the context keys ${AUTH_DOMAIN_NAME_KEY} (e.g. auth.example.com) ` +
        `and ${COGNITO_DOMAIN_PREFIX_KEY} (e.g. my-sample-login), ` +
        `got ${hasCustom ? 'both' : 'neither'}.`,
    );
  }
  if (hasCustom) {
    const authDomainName = requireString(AUTH_DOMAIN_NAME_KEY, authDomainValue, 'auth.example.com');
    if (
      !HOST_PATTERN.test(authDomainName) ||
      !isInZone(authDomainName, zoneName) ||
      authDomainName === domainName
    ) {
      throw invalid(
        AUTH_DOMAIN_NAME_KEY,
        `a lowercase host in the hosted zone ${zoneName} other than ${domainName} ` +
          `(e.g. auth.${zoneName})`,
        authDomainName,
      );
    }
    return { kind: 'custom', domainName: authDomainName };
  }
  const prefix = requireString(COGNITO_DOMAIN_PREFIX_KEY, cognitoPrefixValue, 'my-sample-login');
  if (!COGNITO_PREFIX_PATTERN.test(prefix) || containsReservedWord(prefix)) {
    throw invalid(
      COGNITO_DOMAIN_PREFIX_KEY,
      `1 to 63 lowercase letters, digits or hyphens without ${RESERVED_WORDS.join(', ')} ` +
        `(e.g. my-sample-login)`,
      prefix,
    );
  }
  return { kind: 'prefix', prefix };
}

/** Reads and validates the context of the app or any construct in it. */
export function readConfig(scope: IConstruct): AppConfig {
  const context = (key: string): unknown => scope.node.tryGetContext(key);

  const region = requireMatch(
    REGION_KEY,
    requireString(REGION_KEY, context(REGION_KEY), 'eu-central-1'),
    REGION_PATTERN,
    'an AWS region such as eu-central-1',
  );
  const domainName = requireString(DOMAIN_NAME_KEY, context(DOMAIN_NAME_KEY), 'mcp.example.com');
  const zoneId = requireMatch(
    HOSTED_ZONE_ID_KEY,
    requireString(HOSTED_ZONE_ID_KEY, context(HOSTED_ZONE_ID_KEY), 'Z0123456789EXAMPLE'),
    HOSTED_ZONE_ID_PATTERN,
    'a Route 53 hosted zone ID such as Z0123456789EXAMPLE',
  );
  const zoneName = requireMatch(
    HOSTED_ZONE_NAME_KEY,
    requireString(HOSTED_ZONE_NAME_KEY, context(HOSTED_ZONE_NAME_KEY), 'example.com'),
    HOST_PATTERN,
    'a lowercase domain name without a trailing dot, such as example.com',
  );
  if (!HOST_PATTERN.test(domainName) || !isInZone(domainName, zoneName)) {
    throw invalid(
      DOMAIN_NAME_KEY,
      `a lowercase host equal to or under the hosted zone ${zoneName} (e.g. mcp.${zoneName})`,
      domainName,
    );
  }
  const login = parseLogin(
    context(AUTH_DOMAIN_NAME_KEY),
    context(COGNITO_DOMAIN_PREFIX_KEY),
    zoneName,
    domainName,
  );
  const prefix = parsePrefix(context(PREFIX_KEY));
  const openDcr = parseOpenDcr(context(OPEN_DCR_KEY));
  const alarmEmail = parseAlarmEmail(context(ALARM_EMAIL_KEY));
  const authServerMetadata = parseAuthServerMetadata(context(AUTH_SERVER_METADATA_KEY));
  const consentGate = parseConsentGate(context(CONSENT_GATE_KEY));
  if (consentGate && authServerMetadata !== 'facade') {
    // Clients find the gate only through the facade's authorization server metadata.
    throw invalid(CONSENT_GATE_KEY, 'false when authServerMetadata is cognito', consentGate);
  }
  const consentTtlDays = parseConsentTtlDays(context(CONSENT_TTL_DAYS_KEY));
  if (consentTtlDays !== undefined && !consentGate) {
    throw invalid(CONSENT_TTL_DAYS_KEY, 'unset unless consentGate is true', consentTtlDays);
  }
  const trustedRedirectHosts = parseTrustedRedirectHosts(context(TRUSTED_REDIRECT_HOSTS_KEY));
  const cimdClaudeConnector = parseCimdClaudeConnector(context(CIMD_CLAUDE_CONNECTOR_KEY));
  if (
    cimdClaudeConnector &&
    (!consentGate || !trustedRedirectHosts.includes(CLAUDE_CALLBACK_HOST))
  ) {
    // The connector's callback is shared by every Claude user: only behind the consent page, and
    // the gate accepts the https redirect only on a trusted host.
    throw invalid(
      CIMD_CLAUDE_CONNECTOR_KEY,
      `false unless ${CONSENT_GATE_KEY} is true and ${TRUSTED_REDIRECT_HOSTS_KEY} lists ${CLAUDE_CALLBACK_HOST}`,
      cimdClaudeConnector,
    );
  }
  // Last, so a missing deployment key is reported before a missing account fallback.
  const account = parseAccount(context(ACCOUNT_KEY));
  const origin = `https://${domainName}`;

  return {
    account,
    region,
    prefix,
    stackPrefix: toStackPrefix(prefix),
    domainName,
    origin,
    gatewayResourceUrl: `${origin}${GATEWAY_PATH}`,
    runtimeResourceUrl: `${origin}${RUNTIME_PATH}`,
    hostedZone: { id: zoneId, name: zoneName },
    login,
    loginBaseUrl:
      login.kind === 'custom'
        ? `https://${login.domainName}`
        : `https://${login.prefix}.auth.${region}.amazoncognito.com`,
    openDcr,
    alarmEmail,
    authServerMetadata,
    consentGate,
    consentTtlDays,
    trustedRedirectHosts,
    cimdClaudeConnector,
  };
}
