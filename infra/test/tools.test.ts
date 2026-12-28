import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { handler } from '../lambda/tools/index.mjs';

const context = (tool: string) => ({
  clientContext: { custom: { bedrockAgentCoreToolName: `account___${tool}` } },
});

const GATEWAY = 'https://mcp.example.com/mcp';
const READ = `${GATEWAY}/rentals.read`;
const WRITE = `${GATEWAY}/rentals.write`;
const CALLER = {
  sub: 'user-sub',
  client_id: 'client-1',
  aud: GATEWAY,
  scope: `${READ} ${WRITE}`,
  token_use: 'access',
};

describe('tools', () => {
  beforeEach(() => {
    vi.stubEnv('RESOURCE_URL', GATEWAY);
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  it('show_profile returns the verified caller and ignores a client-supplied user ID', async () => {
    expect(
      await handler({ caller: CALLER, user_id: 'someone-else' }, context('show_profile')),
    ).toEqual({
      ...CALLER,
      ignored_argument_user_id: 'someone-else',
    });
    expect(await handler({ caller: CALLER }, context('show_profile'))).toEqual({
      ...CALLER,
      ignored_argument_user_id: null,
    });
  });

  it('refuses show_profile without a verified caller', async () => {
    expect(await handler({ user_id: 'someone-else' }, context('show_profile'))).toEqual({
      error: 'no verified caller',
    });
  });

  it('runs show_profile with the read scope alone', async () => {
    const caller = { ...CALLER, scope: READ };
    expect(await handler({ caller }, context('show_profile'))).toEqual({
      ...caller,
      ignored_argument_user_id: null,
    });
  });

  it('refuses show_profile without the read scope of this resource, and logs only the outcome', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => undefined);
    const refusals: Record<string, string | undefined> = {
      'the write scope only': WRITE,
      'no scope claim': undefined,
      'the read scope of the other resource': 'https://mcp.example.com/runtime/mcp/rentals.read',
      'a longer name that starts with the scope': `${READ}-admin`,
      'the scope name without the resource': 'rentals.read',
    };
    for (const [why, scope] of Object.entries(refusals)) {
      const caller = { ...CALLER, scope };
      expect(await handler({ caller }, context('show_profile')), why).toEqual({
        error: `this tool needs the scope ${READ}`,
      });
    }
    const lines = log.mock.calls.map(([line]) => String(line));
    expect(lines).toHaveLength(Object.keys(refusals).length);
    for (const line of lines) {
      expect(JSON.parse(line)).toEqual({
        msg: 'tool outcome',
        tool: 'show_profile',
        outcome: 'missing_scope',
      });
    }
  });

  it('refuses show_profile without RESOURCE_URL (fail closed)', async () => {
    vi.spyOn(console, 'log').mockImplementation(() => undefined);
    vi.stubEnv('RESOURCE_URL', '');
    expect(await handler({ caller: CALLER }, context('show_profile'))).toEqual({
      error: 'the server has no RESOURCE_URL',
    });
  });

  it('rejects unknown tools, including the rental tools that moved to AgentCore Runtime', async () => {
    for (const tool of ['ping', 'whoami', 'list_unicorns', 'rent_unicorn', 'return_unicorn']) {
      expect(await handler({ caller: CALLER }, context(tool))).toEqual({
        error: `unknown tool ${JSON.stringify(tool)}`,
      });
    }
  });
});
