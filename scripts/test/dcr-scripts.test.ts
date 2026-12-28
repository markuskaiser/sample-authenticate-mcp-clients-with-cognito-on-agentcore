import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const SCRIPTS = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function run(script: string, args: string[] = [], env: Record<string, string> = {}) {
  const result = spawnSync('bash', [resolve(SCRIPTS, script), ...args], {
    env: { ...process.env, ...env },
    encoding: 'utf8',
  });
  return {
    status: result.status,
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? '',
    output: `${result.stdout ?? ''}${result.stderr ?? ''}`,
  };
}

// ── probe-register.sh ─────────────────────────────────────────────────────────

describe('probe-register.sh', () => {
  it('passes bash -n', () => {
    const r = spawnSync('bash', ['-n', resolve(SCRIPTS, 'probe-register.sh')], {
      encoding: 'utf8',
    });
    expect(r.status).toBe(0);
  });

  it('exits 2 with no arguments', () => {
    const r = run('probe-register.sh');
    expect(r.status).toBe(2);
    expect(r.output).toContain('Usage:');
  });

  it('exits 2 when AUTH_DOMAIN is unset', () => {
    const r = run('probe-register.sh', ['http://localhost/oauth/callback'], { AUTH_DOMAIN: '' });
    expect(r.status).toBe(2);
    expect(r.output).toContain('AUTH_DOMAIN is required');
  });

  it('shows usage for --help', () => {
    const r = run('probe-register.sh', ['--help']);
    expect(r.status).toBe(2);
    expect(r.output).toContain('Usage:');
  });
});

// ── probe-code-flow.sh ────────────────────────────────────────────────────────

describe('probe-code-flow.sh', () => {
  it('passes bash -n', () => {
    const r = spawnSync('bash', ['-n', resolve(SCRIPTS, 'probe-code-flow.sh')], {
      encoding: 'utf8',
    });
    expect(r.status).toBe(0);
  });

  it('exits 2 with no arguments', () => {
    const r = run('probe-code-flow.sh');
    expect(r.status).toBe(2);
    expect(r.output).toContain('Usage:');
  });

  it('exits 2 with too few arguments', () => {
    const r = run('probe-code-flow.sh', ['client-id', 'http://localhost/cb']);
    expect(r.status).toBe(2);
  });

  it('exits 2 when AUTH_DOMAIN is unset', () => {
    const r = run(
      'probe-code-flow.sh',
      ['client-id', 'http://localhost/cb', 'https://mcp.example.com/mcp'],
      { AUTH_DOMAIN: '' },
    );
    expect(r.status).toBe(2);
    expect(r.output).toContain('AUTH_DOMAIN is required');
  });

  it('shows usage for --help', () => {
    const r = run('probe-code-flow.sh', ['--help']);
    expect(r.status).toBe(2);
    expect(r.output).toContain('Usage:');
  });
});

// ── dcr-clients.sh ────────────────────────────────────────────────────────────

describe('dcr-clients.sh', () => {
  it('passes bash -n', () => {
    const r = spawnSync('bash', ['-n', resolve(SCRIPTS, 'dcr-clients.sh')], {
      encoding: 'utf8',
    });
    expect(r.status).toBe(0);
  });

  it('exits 2 with no arguments', () => {
    const r = run('dcr-clients.sh');
    expect(r.status).toBe(2);
    expect(r.output).toContain('Usage:');
  });

  it('exits 2 without AWS_REGION for list', () => {
    const r = run('dcr-clients.sh', ['list', 'eu-central-1_example'], { AWS_REGION: '' });
    expect(r.status).toBe(2);
    expect(r.output).toContain('AWS_REGION is required');
  });

  it('exits 2 without AWS_REGION for delete', () => {
    const r = run('dcr-clients.sh', ['delete', 'dcr_abc123', 'eu-central-1_example'], {
      AWS_REGION: '',
    });
    expect(r.status).toBe(2);
    expect(r.output).toContain('AWS_REGION is required');
  });

  it('exits 2 for an unknown subcommand', () => {
    const r = run('dcr-clients.sh', ['purge'], { AWS_REGION: 'eu-central-1' });
    expect(r.status).toBe(2);
    expect(r.output).toContain('unknown subcommand');
  });

  it('refuses a non-dcr_ client ID', () => {
    const r = run('dcr-clients.sh', ['delete', 'pre-gateway-claude', 'eu-central-1_example'], {
      AWS_REGION: 'eu-central-1',
    });
    expect(r.status).toBe(1);
    expect(r.output).toContain('refused');
    expect(r.output).toContain('pre-gateway-claude');
  });

  it('requires --yes when --all is given', () => {
    const r = run('dcr-clients.sh', ['delete', '--all', 'eu-central-1_example'], {
      AWS_REGION: 'eu-central-1',
    });
    expect(r.status).toBe(2);
    expect(r.output).toContain('--yes');
  });

  it('refuses combining --all with explicit IDs', () => {
    const r = run(
      'dcr-clients.sh',
      ['delete', '--all', '--yes', 'dcr_abc123', 'eu-central-1_example'],
      { AWS_REGION: 'eu-central-1' },
    );
    expect(r.status).toBe(2);
    expect(r.output).toContain('cannot combine');
  });

  it('exits 2 when no pool ID is given and USER_POOL_ID is unset', () => {
    const r = run('dcr-clients.sh', ['list'], { AWS_REGION: 'eu-central-1', USER_POOL_ID: '' });
    expect(r.status).toBe(2);
    expect(r.output).toContain('user pool ID required');
  });

  it('shows usage for --help', () => {
    const r = run('dcr-clients.sh', ['--help']);
    expect(r.status).toBe(2);
    expect(r.output).toContain('Usage:');
  });
});

// ── managed-login-trail.sh ────────────────────────────────────────────────────

describe('managed-login-trail.sh', () => {
  it('passes bash -n', () => {
    const r = spawnSync('bash', ['-n', resolve(SCRIPTS, 'managed-login-trail.sh')], {
      encoding: 'utf8',
    });
    expect(r.status).toBe(0);
  });

  it('exits 2 without AWS_REGION', () => {
    const r = run('managed-login-trail.sh', [], { AWS_REGION: '' });
    expect(r.status).toBe(2);
    expect(r.output).toContain('AWS_REGION is required');
  });

  it('shows usage for --help', () => {
    const r = run('managed-login-trail.sh', ['--help'], { AWS_REGION: '' });
    expect(r.status).toBe(2);
    expect(r.output).toContain('Usage:');
  });

  it('exits 2 without USER_POOL_ID', () => {
    const r = run('managed-login-trail.sh', [], { AWS_REGION: 'eu-central-1', USER_POOL_ID: '' });
    expect(r.status).toBe(2);
    expect(r.output).toContain('USER_POOL_ID is required');
  });

  it('filters the events by the user pool', () => {
    const src = readFileSync(resolve(SCRIPTS, 'managed-login-trail.sh'), 'utf8');
    expect(src).toContain('select(.additionalEventData.userPoolId == $pool)');
  });

  it('filter includes Register_POST', () => {
    // Verify the script text includes Register_POST in the event filter.
    // readFileSync imported at top of file
    const src = readFileSync(resolve(SCRIPTS, 'managed-login-trail.sh'), 'utf8');
    expect(src).toContain('Register_POST');
  });
});

// ── probe-authorize.sh ────────────────────────────────────────────────────────

describe('probe-authorize.sh', () => {
  it('passes bash -n', () => {
    const r = spawnSync('bash', ['-n', resolve(SCRIPTS, 'probe-authorize.sh')], {
      encoding: 'utf8',
    });
    expect(r.status).toBe(0);
  });

  it('exits 2 with no arguments', () => {
    const r = run('probe-authorize.sh');
    expect(r.status).toBe(2);
    expect(r.output).toContain('Usage:');
  });

  it('exits 2 when AUTH_DOMAIN is unset', () => {
    const r = run(
      'probe-authorize.sh',
      ['client-id', 'http://localhost/cb', 'https://mcp.example.com/mcp'],
      { AUTH_DOMAIN: '' },
    );
    expect(r.status).toBe(2);
    expect(r.output).toContain('AUTH_DOMAIN is required');
  });
});

// ── discovery-walk.sh ─────────────────────────────────────────────────────────

describe('discovery-walk.sh', () => {
  it('passes bash -n', () => {
    const r = spawnSync('bash', ['-n', resolve(SCRIPTS, 'discovery-walk.sh')], {
      encoding: 'utf8',
    });
    expect(r.status).toBe(0);
  });

  it('exits 2 with no arguments', () => {
    const r = run('discovery-walk.sh');
    expect(r.status).toBe(2);
    expect(r.output).toContain('Usage:');
  });

  it('prints authorization_response_iss_parameter_supported in its source', () => {
    // readFileSync imported at top of file
    const src = readFileSync(resolve(SCRIPTS, 'discovery-walk.sh'), 'utf8');
    expect(src).toContain('authorization_response_iss_parameter_supported');
  });

  it('checks the well-known PRM path on the origin', () => {
    // readFileSync imported at top of file
    const src = readFileSync(resolve(SCRIPTS, 'discovery-walk.sh'), 'utf8');
    expect(src).toContain('oauth-protected-resource');
  });
});
