import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';

const SCRIPTS = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const SCRIPT = resolve(SCRIPTS, 'consents.sh');

// ── helpers ────────────────────────────────────────────────────────────────

/** DynamoDB item shape for a consent record (DynamoDB JSON). */
interface ConsentItem {
  pk: string;
  sk: string;
  clientName?: string;
  redirectHost: string;
  grantedAt: number;
  expiresAt?: number;
}

function dynamoItem(c: ConsentItem): string {
  const item: Record<string, unknown> = {
    pk: { S: c.pk },
    sk: { S: c.sk },
    redirectHost: { S: c.redirectHost },
    grantedAt: { N: String(c.grantedAt) },
  };
  if (c.clientName != null) item.clientName = { S: c.clientName };
  if (c.expiresAt != null) item.expiresAt = { N: String(c.expiresAt) };
  return JSON.stringify(item);
}

/** Build a DynamoDB Query/Scan response with the given items. */
function dynamoResponse(items: ConsentItem[]): string {
  return JSON.stringify({
    Items: items.map((i) => JSON.parse(dynamoItem(i)) as unknown),
    Count: items.length,
  });
}

/**
 * Build a Cognito list-users response. Each entry uses a Username distinct from its sub so
 * tests that check the returned identifier verify the sub attribute is used, not Username.
 */
function cognitoListUsersResponse(subs: string[]): string {
  return JSON.stringify({
    Users: subs.map((sub) => ({
      Username: `cognito-username-${sub}`, // deliberately different from sub
      Attributes: [
        { Name: 'sub', Value: sub },
        { Name: 'email', Value: 'user@example.com' },
      ],
      UserStatus: 'CONFIRMED',
      Enabled: true,
    })),
  });
}

/** Shared consent records used in several tests. */
const NOW_EPOCH = Math.floor(Date.now() / 1000);
const FUTURE_EPOCH = NOW_EPOCH + 86400; // 24 h from now
const PAST_EPOCH = NOW_EPOCH - 86400; // 24 h ago

const CONSENT_DCR: ConsentItem = {
  pk: 'sub-abc',
  sk: 'dcr_client1 https://mcp.example.com/mcp/rentals.read',
  clientName: 'My DCR Client',
  redirectHost: 'localhost',
  grantedAt: NOW_EPOCH - 100,
};

const CONSENT_CIMD: ConsentItem = {
  pk: 'sub-abc',
  sk: 'https://example.com/client.json https://mcp.example.com/mcp/rentals.read',
  clientName: 'CIMD Client',
  redirectHost: 'localhost',
  grantedAt: NOW_EPOCH - 200,
  expiresAt: FUTURE_EPOCH,
};

const CONSENT_EXPIRED: ConsentItem = {
  pk: 'sub-xyz',
  sk: 'dcr_client2 https://mcp.example.com/mcp/rentals.read',
  redirectHost: 'localhost',
  grantedAt: NOW_EPOCH - 7200,
  expiresAt: PAST_EPOCH,
};

const PENDING_ITEM: ConsentItem = {
  pk: 'pending#some-id',
  sk: 'pending',
  redirectHost: '',
  grantedAt: 0,
};

// ── fake aws CLI factory ───────────────────────────────────────────────────

interface FakeAwsConfig {
  /** Response for `dynamodb query` and `dynamodb scan` calls (success path). */
  dynamoItems?: ConsentItem[];
  /** Subs returned by `cognito-idp list-users` (success path). */
  cognitoSubs?: string[];
  /** If true, `dynamodb delete-item` exits non-zero to simulate failure. */
  deleteItemFails?: boolean;
  /** If true, `dynamodb query` exits non-zero (simulates no permission / wrong table). */
  queryFails?: boolean;
  /** If true, `dynamodb scan` exits non-zero (simulates no permission / wrong table). */
  scanFails?: boolean;
  /** If true, `cognito-idp list-users` exits non-zero (simulates no permission). */
  listUsersFails?: boolean;
}

let tmpDir: string | undefined;

function createFakeAws(cfg: FakeAwsConfig): string {
  tmpDir = mkdtempSync(join(tmpdir(), 'consents-test-'));
  const binDir = join(tmpDir, 'bin');
  mkdirSync(binDir);

  const dynamoJson = cfg.dynamoItems != null ? dynamoResponse(cfg.dynamoItems) : '{"Items":[]}';
  const cognitoJson =
    cfg.cognitoSubs != null ? cognitoListUsersResponse(cfg.cognitoSubs) : '{"Users":[]}';

  const script = [
    '#!/usr/bin/env bash',
    '# fake aws CLI for consents tests',
    `DYNAMO_RESPONSE=${JSON.stringify(dynamoJson)}`,
    `COGNITO_RESPONSE=${JSON.stringify(cognitoJson)}`,
    `DELETE_FAILS=${cfg.deleteItemFails ? 'true' : 'false'}`,
    `QUERY_FAILS=${cfg.queryFails ? 'true' : 'false'}`,
    `SCAN_FAILS=${cfg.scanFails ? 'true' : 'false'}`,
    `LIST_USERS_FAILS=${cfg.listUsersFails ? 'true' : 'false'}`,
    'SERVICE=$1',
    'OPERATION=$2',
    'case "$SERVICE $OPERATION" in',
    '  "dynamodb query")',
    '    if $QUERY_FAILS; then echo "simulated query failure" >&2; exit 1; fi',
    '    echo "$DYNAMO_RESPONSE" ;;',
    '  "dynamodb scan")',
    '    if $SCAN_FAILS; then echo "simulated scan failure" >&2; exit 1; fi',
    '    echo "$DYNAMO_RESPONSE" ;;',
    '  "dynamodb delete-item")',
    '    if $DELETE_FAILS; then echo "simulated delete failure" >&2; exit 1; fi ;;',
    '  "cognito-idp list-users")',
    '    if $LIST_USERS_FAILS; then echo "simulated list-users failure" >&2; exit 1; fi',
    '    echo "$COGNITO_RESPONSE" ;;',
    '  *)',
    '    echo "fake aws: unhandled: $SERVICE $OPERATION" >&2',
    '    exit 1 ;;',
    'esac',
  ].join('\n');

  const fakePath = join(binDir, 'aws');
  writeFileSync(fakePath, script, { mode: 0o755 });
  return binDir;
}

function cleanupFakeAws(): void {
  if (tmpDir) {
    rmSync(tmpDir, { recursive: true, force: true });
    tmpDir = undefined;
  }
}

/** Run consents.sh with args, extra env, and optional override PATH. */
function run(
  args: string[],
  env: Record<string, string> = {},
  fakeBinDir?: string,
  stdin?: string,
): { status: number | null; stdout: string; stderr: string; output: string } {
  const PATH = fakeBinDir
    ? `${fakeBinDir}:${process.env['PATH'] ?? ''}`
    : (process.env['PATH'] ?? '');
  const result = spawnSync('bash', [SCRIPT, ...args], {
    env: { ...process.env, PATH, ...env },
    input: stdin,
    encoding: 'utf8',
  });
  return {
    status: result.status,
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? '',
    output: `${result.stdout ?? ''}${result.stderr ?? ''}`,
  };
}

// ── tests ──────────────────────────────────────────────────────────────────

describe('consents.sh', () => {
  // The script parses AWS CLI output with jq, so these tests need jq on PATH (the CI job
  // installs it). Fail once with a clear message instead of in every test.
  beforeAll(() => {
    if (spawnSync('jq', ['--version']).status !== 0) {
      throw new Error('scripts/consents.sh tests need jq on PATH');
    }
  });

  afterEach(() => {
    cleanupFakeAws();
  });

  // ── syntax and basic validation ──────────────────────────────────────────

  it('passes bash -n', () => {
    const r = spawnSync('bash', ['-n', SCRIPT], { encoding: 'utf8' });
    expect(r.status).toBe(0);
  });

  it('exits 2 with no arguments', () => {
    const r = run([]);
    expect(r.status).toBe(2);
    expect(r.output).toContain('Usage:');
  });

  it('exits 2 for --help', () => {
    const r = run(['--help']);
    expect(r.status).toBe(2);
    expect(r.output).toContain('Usage:');
  });

  it('exits 2 for -h', () => {
    const r = run(['-h']);
    expect(r.status).toBe(2);
    expect(r.output).toContain('Usage:');
  });

  it('exits 2 without AWS_REGION', () => {
    const r = run(['list'], { AWS_REGION: '', CONSENT_TABLE: 'my-table' });
    expect(r.status).toBe(2);
    expect(r.output).toContain('AWS_REGION is required');
  });

  it('exits 2 without CONSENT_TABLE', () => {
    const r = run(['list'], { AWS_REGION: 'eu-central-1', CONSENT_TABLE: '' });
    expect(r.status).toBe(2);
    expect(r.output).toContain('CONSENT_TABLE is required');
  });

  it('exits 2 for an unknown subcommand', () => {
    const r = run(['purge'], { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' });
    expect(r.status).toBe(2);
    expect(r.output).toContain('unknown subcommand');
  });

  it('exits 2 for an unknown flag', () => {
    const r = run(['list', '--bogus'], { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' });
    expect(r.status).toBe(2);
    expect(r.output).toContain('unknown flag');
  });

  // ── email-to-sub resolution ──────────────────────────────────────────────

  describe('email-to-sub resolution', () => {
    it('exits 1 when no Cognito user matches the e-mail', () => {
      const bin = createFakeAws({ cognitoSubs: [], dynamoItems: [] });
      const r = run(
        ['list', '--user', 'nobody@example.com', 'eu-central-1_pool'],
        { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' },
        bin,
      );
      expect(r.status).toBe(1);
      expect(r.output).toContain('no Cognito user found');
    });

    it('exits 1 when multiple Cognito users match the e-mail', () => {
      const bin = createFakeAws({ cognitoSubs: ['sub-aaa', 'sub-bbb'], dynamoItems: [] });
      const r = run(
        ['list', '--user', 'dup@example.com', 'eu-central-1_pool'],
        { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' },
        bin,
      );
      expect(r.status).toBe(1);
      expect(r.output).toContain('2 users found');
    });

    it('resolves the sub attribute (not Username) when given an e-mail', () => {
      // cognitoListUsersResponse sets Username = "cognito-username-sub-abc",
      // sub attribute = "sub-abc". The script must use the sub attribute.
      const bin = createFakeAws({ cognitoSubs: ['sub-abc'], dynamoItems: [CONSENT_DCR] });
      const r = run(
        ['list', '--user', 'user@example.com', 'eu-central-1_pool'],
        { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' },
        bin,
      );
      expect(r.status).toBe(0);
      expect(r.output).toContain('sub-abc');
      expect(r.output).not.toContain('cognito-username-sub-abc');
    });

    it('treats a value without @ as a sub directly (no Cognito call needed)', () => {
      // The fake aws would exit 1 on cognito-idp list-users, but it should not be called.
      const bin = createFakeAws({ cognitoSubs: undefined, dynamoItems: [CONSENT_DCR] });
      const r = run(
        ['list', '--user', 'sub-abc'],
        { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' },
        bin,
      );
      expect(r.status).toBe(0);
    });

    it('exits 2 when --user is an e-mail but no pool ID is provided', () => {
      const bin = createFakeAws({ cognitoSubs: ['sub-abc'], dynamoItems: [] });
      const r = run(
        ['list', '--user', 'user@example.com'],
        { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table', USER_POOL_ID: '' },
        bin,
      );
      expect(r.status).toBe(2);
      expect(r.output).toContain('pool');
    });

    it('accepts USER_POOL_ID env var instead of positional pool-id', () => {
      const bin = createFakeAws({ cognitoSubs: ['sub-abc'], dynamoItems: [CONSENT_DCR] });
      const r = run(
        ['list', '--user', 'user@example.com'],
        {
          AWS_REGION: 'eu-central-1',
          CONSENT_TABLE: 'my-table',
          USER_POOL_ID: 'eu-central-1_pool',
        },
        bin,
      );
      expect(r.status).toBe(0);
      expect(r.output).toContain('sub-abc');
    });

    it('exits non-zero with stderr when list-users fails (list)', () => {
      const bin = createFakeAws({
        listUsersFails: true,
        dynamoItems: [CONSENT_DCR],
      });
      const r = run(
        ['list', '--user', 'user@example.com', 'eu-central-1_pool'],
        { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' },
        bin,
      );
      expect(r.status).not.toBe(0);
      expect(r.stderr).toBeTruthy();
      expect(r.output).not.toContain('no matching consent records');
    });

    it('exits non-zero with stderr when list-users fails (revoke)', () => {
      const bin = createFakeAws({ listUsersFails: true, dynamoItems: [CONSENT_DCR] });
      const r = run(
        ['revoke', '--user', 'user@example.com', 'eu-central-1_pool', '--yes'],
        { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' },
        bin,
      );
      expect(r.status).not.toBe(0);
      expect(r.stderr).toBeTruthy();
      expect(r.output).not.toContain('no matching consent records');
      expect(r.output).not.toContain('deleted:');
    });
  });

  // ── failed AWS calls propagate ────────────────────────────────────────────

  describe('failed AWS calls', () => {
    it('exits non-zero with stderr when query fails (list --user sub)', () => {
      const bin = createFakeAws({ queryFails: true });
      const r = run(
        ['list', '--user', 'sub-abc'],
        { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' },
        bin,
      );
      expect(r.status).not.toBe(0);
      expect(r.stderr).toBeTruthy();
      expect(r.output).not.toContain('no matching consent records');
    });

    it('exits non-zero with stderr when scan fails (list without --user)', () => {
      const bin = createFakeAws({ scanFails: true });
      const r = run(['list'], { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' }, bin);
      expect(r.status).not.toBe(0);
      expect(r.stderr).toBeTruthy();
      expect(r.output).not.toContain('no matching consent records');
    });

    it('exits non-zero when query fails in revoke and makes no delete calls', () => {
      const bin = createFakeAws({ queryFails: true });
      const r = run(
        ['revoke', '--user', 'sub-abc', '--yes'],
        { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' },
        bin,
      );
      expect(r.status).not.toBe(0);
      expect(r.stderr).toBeTruthy();
      expect(r.output).not.toContain('no matching consent records');
      expect(r.output).not.toContain('deleted:');
    });

    it('exits non-zero when scan fails in revoke and makes no delete calls', () => {
      const bin = createFakeAws({ scanFails: true });
      const r = run(
        ['revoke', '--all-users', '--client', 'dcr_client1', '--yes'],
        { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' },
        bin,
      );
      expect(r.status).not.toBe(0);
      expect(r.stderr).toBeTruthy();
      expect(r.output).not.toContain('no matching consent records');
      expect(r.output).not.toContain('deleted:');
    });
  });

  // ── list subcommand ──────────────────────────────────────────────────────

  describe('list', () => {
    it('uses Query when --user is given', () => {
      const bin = createFakeAws({ dynamoItems: [CONSENT_DCR] });
      const r = run(
        ['list', '--user', 'sub-abc'],
        { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' },
        bin,
      );
      expect(r.status).toBe(0);
      expect(r.output).toContain('dcr_client1');
    });

    it('uses Scan when --user is not given', () => {
      const bin = createFakeAws({ dynamoItems: [CONSENT_DCR, CONSENT_CIMD] });
      const r = run(['list'], { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' }, bin);
      expect(r.status).toBe(0);
      expect(r.output).toContain('dcr_client1');
      expect(r.output).toContain('example.com/client.json');
    });

    it('skips pending items in a Scan result', () => {
      const bin = createFakeAws({ dynamoItems: [PENDING_ITEM, CONSENT_DCR] });
      const r = run(['list'], { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' }, bin);
      expect(r.status).toBe(0);
      expect(r.output).not.toContain('pending#');
      expect(r.output).toContain('dcr_client1');
    });

    it('prints client_name, client_id, scope, redirect_host, granted and expires', () => {
      const bin = createFakeAws({ dynamoItems: [CONSENT_CIMD] });
      const r = run(['list'], { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' }, bin);
      expect(r.status).toBe(0);
      expect(r.output).toContain('CIMD Client');
      expect(r.output).toContain('example.com/client.json');
      expect(r.output).toContain('rentals.read');
      expect(r.output).toContain('localhost');
    });

    it('marks an expired record as [EXPIRED]', () => {
      const bin = createFakeAws({ dynamoItems: [CONSENT_EXPIRED] });
      const r = run(['list'], { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' }, bin);
      expect(r.status).toBe(0);
      expect(r.output).toContain('[EXPIRED]');
    });

    it('does not mark a future expiry as expired', () => {
      const bin = createFakeAws({ dynamoItems: [CONSENT_CIMD] });
      const r = run(['list'], { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' }, bin);
      expect(r.status).toBe(0);
      expect(r.output).not.toContain('[EXPIRED]');
    });

    it('shows "never" for a consent with no expiry', () => {
      const bin = createFakeAws({ dynamoItems: [CONSENT_DCR] });
      const r = run(['list'], { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' }, bin);
      expect(r.status).toBe(0);
      expect(r.output).toContain('never');
    });

    it('prints "(no matching consent records)" when the table is empty', () => {
      const bin = createFakeAws({ dynamoItems: [] });
      const r = run(['list'], { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' }, bin);
      expect(r.status).toBe(0);
      expect(r.output).toContain('no matching consent records');
    });

    it('filters by --client when given', () => {
      const bin = createFakeAws({ dynamoItems: [CONSENT_DCR, CONSENT_CIMD] });
      const r = run(
        ['list', '--client', 'dcr_client1'],
        { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' },
        bin,
      );
      expect(r.status).toBe(0);
      expect(r.output).toContain('dcr_client1');
      expect(r.output).not.toContain('CIMD Client');
    });

    it('filters by --scope when given', () => {
      const otherScope: ConsentItem = {
        pk: 'sub-other',
        sk: 'dcr_client3 https://mcp.example.com/runtime/mcp/rentals.read',
        redirectHost: 'localhost',
        grantedAt: NOW_EPOCH - 10,
      };
      const bin = createFakeAws({ dynamoItems: [CONSENT_DCR, otherScope] });
      const r = run(
        ['list', '--scope', 'https://mcp.example.com/mcp/rentals.read'],
        { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' },
        bin,
      );
      expect(r.status).toBe(0);
      expect(r.output).toContain('dcr_client1');
      expect(r.output).not.toContain('dcr_client3');
    });
  });

  // ── revoke subcommand ────────────────────────────────────────────────────

  describe('revoke', () => {
    it('exits 2 without --user or --all-users', () => {
      const bin = createFakeAws({ dynamoItems: [] });
      const r = run(
        ['revoke', '--yes'],
        { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' },
        bin,
      );
      expect(r.status).toBe(2);
      expect(r.output).toContain('--user');
    });

    it('exits 2 when --all-users is given without --client', () => {
      const bin = createFakeAws({ dynamoItems: [] });
      const r = run(
        ['revoke', '--all-users', '--yes'],
        { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' },
        bin,
      );
      expect(r.status).toBe(2);
      expect(r.output).toContain('--client');
    });

    it('exits 2 when both --user and --all-users are given', () => {
      const bin = createFakeAws({ dynamoItems: [CONSENT_DCR] });
      const r = run(
        ['revoke', '--user', 'sub-abc', '--all-users', '--client', 'dcr_client1', '--yes'],
        { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' },
        bin,
      );
      expect(r.status).toBe(2);
      expect(r.output).toContain('cannot combine');
    });

    it('exits 0 with a message when no matching records are found', () => {
      const bin = createFakeAws({ dynamoItems: [] });
      const r = run(
        ['revoke', '--user', 'sub-nobody', '--yes'],
        { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' },
        bin,
      );
      expect(r.status).toBe(0);
      expect(r.output).toContain('no matching consent records');
    });

    it('aborts without deleting when confirmation is refused (answer n)', () => {
      const bin = createFakeAws({ dynamoItems: [CONSENT_DCR] });
      const r = run(
        ['revoke', '--user', 'sub-abc'],
        { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' },
        bin,
        'n\n',
      );
      expect(r.status).toBe(0);
      expect(r.output).toContain('Aborted');
      expect(r.output).not.toContain('deleted:');
    });

    it('aborts without deleting when stdin is empty (EOF at confirmation)', () => {
      // Empty string stdin simulates immediate EOF from read.
      const bin = createFakeAws({ dynamoItems: [CONSENT_DCR] });
      const r = run(
        ['revoke', '--user', 'sub-abc'],
        { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' },
        bin,
        '',
      );
      expect(r.status).toBe(0);
      expect(r.output).toContain('Aborted');
      expect(r.output).not.toContain('deleted:');
    });

    it('deletes the matching record with --yes and prints what was deleted', () => {
      const bin = createFakeAws({ dynamoItems: [CONSENT_DCR] });
      const r = run(
        ['revoke', '--user', 'sub-abc', '--yes'],
        { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' },
        bin,
      );
      expect(r.status).toBe(0);
      expect(r.output).toContain('deleted: 1');
      expect(r.output).toContain('failed: 0');
    });

    it('deletes with --all-users --client --yes', () => {
      const bin = createFakeAws({ dynamoItems: [CONSENT_DCR, CONSENT_EXPIRED] });
      const r = run(
        ['revoke', '--all-users', '--client', 'dcr_client1', '--yes'],
        { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' },
        bin,
      );
      expect(r.status).toBe(0);
      // Only CONSENT_DCR has client dcr_client1; CONSENT_EXPIRED has dcr_client2
      expect(r.output).toContain('deleted: 1');
    });

    it('reports failed deletes and exits non-zero', () => {
      const bin = createFakeAws({ dynamoItems: [CONSENT_DCR], deleteItemFails: true });
      const r = run(
        ['revoke', '--user', 'sub-abc', '--yes'],
        { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' },
        bin,
      );
      expect(r.status).not.toBe(0);
      expect(r.output).toContain('failed: 1');
    });

    it('prints the access-token expiry note after a successful revoke', () => {
      const bin = createFakeAws({ dynamoItems: [CONSENT_DCR] });
      const r = run(
        ['revoke', '--user', 'sub-abc', '--yes'],
        { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' },
        bin,
      );
      expect(r.status).toBe(0);
      expect(r.output).toContain('access token');
    });

    it('filters by --scope when given with --user', () => {
      const bin = createFakeAws({ dynamoItems: [CONSENT_DCR, CONSENT_CIMD] });
      const r = run(
        [
          'revoke',
          '--user',
          'sub-abc',
          '--scope',
          'https://mcp.example.com/mcp/rentals.read',
          '--yes',
        ],
        { AWS_REGION: 'eu-central-1', CONSENT_TABLE: 'my-table' },
        bin,
      );
      expect(r.status).toBe(0);
      // Both CONSENT_DCR and CONSENT_CIMD share the same scope, so both should be deleted.
      expect(r.output).toContain('deleted: 2');
    });
  });
});
