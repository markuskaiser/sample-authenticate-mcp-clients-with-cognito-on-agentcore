import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createHandler } from '../lambda/dcr-guard/reaper.mjs';

const POOL_ID = 'us-east-1_POOL';
const NAMESPACE = 'DcrGuard';

/** Extract the EMF log line from all log calls. */
function findEmf(log: ReturnType<typeof vi.fn>): Record<string, unknown> {
  const line = log.mock.calls
    .map((c: unknown[]) => String(c[0]))
    .find((s: string) => s.includes('"_aws"'));
  if (!line) throw new Error('No EMF log line found');
  return JSON.parse(line) as Record<string, unknown>;
}

describe('DCR guard reaper', () => {
  let log: ReturnType<typeof vi.fn>;
  let listClients: ReturnType<typeof vi.fn>;
  let describeClient: ReturnType<typeof vi.fn>;
  let deleteClient: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    log = vi.fn();
    listClients = vi.fn().mockResolvedValue({ clients: [], nextToken: undefined });
    describeClient = vi.fn().mockResolvedValue({
      CallbackURLs: ['http://localhost/cb'],
      CreationDate: new Date(),
    });
    deleteClient = vi.fn().mockResolvedValue(undefined);

    vi.stubEnv('USER_POOL_ID', POOL_ID);
    vi.stubEnv('METRIC_NAMESPACE', NAMESPACE);
    vi.stubEnv('EXTRA_REDIRECT_URIS', '[]');
  });

  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('deletes only disallowed dcr_ clients, not allowed ones', async () => {
    listClients.mockResolvedValue({
      clients: [
        { ClientId: 'dcr_evil', ClientName: 'evil' },
        { ClientId: 'dcr_good', ClientName: 'good' },
      ],
      nextToken: undefined,
    });
    describeClient
      .mockResolvedValueOnce({
        CallbackURLs: ['https://evil.example/cb'],
        CreationDate: new Date(),
      })
      .mockResolvedValueOnce({ CallbackURLs: ['http://localhost/cb'], CreationDate: new Date() });

    const handler = createHandler({ listClients, describeClient, deleteClient, log });
    await handler();

    expect(deleteClient).toHaveBeenCalledOnce();
    expect(deleteClient).toHaveBeenCalledWith(POOL_ID, 'dcr_evil');
  });

  it('ignores non-dcr_ clients entirely (no describe, no delete)', async () => {
    listClients.mockResolvedValue({
      clients: [{ ClientId: 'pre-gateway-local' }, { ClientId: 'cimd-base' }],
      nextToken: undefined,
    });

    const handler = createHandler({ listClients, describeClient, deleteClient, log });
    await handler();

    expect(describeClient).not.toHaveBeenCalled();
    expect(deleteClient).not.toHaveBeenCalled();
  });

  it('paginates through all pages using NextToken', async () => {
    listClients
      .mockResolvedValueOnce({
        clients: [{ ClientId: 'dcr_a' }],
        nextToken: 'page2',
      })
      .mockResolvedValueOnce({
        clients: [{ ClientId: 'dcr_b' }],
        nextToken: undefined,
      });
    describeClient.mockResolvedValue({
      CallbackURLs: ['http://localhost/'],
      CreationDate: new Date(),
    });

    const handler = createHandler({ listClients, describeClient, deleteClient, log });
    await handler();

    expect(listClients).toHaveBeenCalledTimes(2);
    expect(listClients).toHaveBeenNthCalledWith(1, POOL_ID, undefined);
    expect(listClients).toHaveBeenNthCalledWith(2, POOL_ID, 'page2');
    expect(describeClient).toHaveBeenCalledTimes(2);
  });

  describe('NewDcrClients count', () => {
    it('counts only dcr_ clients created within the 60-second window', async () => {
      const runAt = 1_000_000;
      const newDate = new Date(runAt - 30_000); // 30 s ago — within window
      const oldDate = new Date(runAt - 90_000); // 90 s ago — outside window

      listClients.mockResolvedValue({
        clients: [{ ClientId: 'dcr_new' }, { ClientId: 'dcr_old' }],
        nextToken: undefined,
      });
      describeClient
        .mockResolvedValueOnce({ CallbackURLs: ['http://localhost/'], CreationDate: newDate })
        .mockResolvedValueOnce({ CallbackURLs: ['http://localhost/'], CreationDate: oldDate });

      const handler = createHandler({
        listClients,
        describeClient,
        deleteClient,
        log,
        now: () => runAt,
      });
      await handler();

      const emf = findEmf(log);
      expect(emf['NewDcrClients']).toBe(1);
      expect(emf['DcrClients']).toBe(2);
      expect(emf['DeletedDcrClients']).toBe(0);
    });

    it('counts a client created exactly at the window boundary as new', async () => {
      const runAt = 1_000_000;
      const boundaryDate = new Date(runAt - 60_000); // exactly at boundary

      listClients.mockResolvedValue({
        clients: [{ ClientId: 'dcr_boundary' }],
        nextToken: undefined,
      });
      describeClient.mockResolvedValue({
        CallbackURLs: ['http://localhost/'],
        CreationDate: boundaryDate,
      });

      const handler = createHandler({
        listClients,
        describeClient,
        deleteClient,
        log,
        now: () => runAt,
      });
      await handler();

      const emf = findEmf(log);
      expect(emf['NewDcrClients']).toBe(1);
    });
  });

  describe('EMF metrics', () => {
    it('emits exactly one EMF log line with valid structure', async () => {
      const handler = createHandler({ listClients, describeClient, deleteClient, log });
      await handler();

      const emfLines = log.mock.calls
        .map((c: unknown[]) => String(c[0]))
        .filter((s: string) => s.includes('"_aws"'));
      expect(emfLines).toHaveLength(1);

      const emf = JSON.parse(emfLines[0]!) as Record<string, unknown>;
      const aws = emf['_aws'] as Record<string, unknown>;
      expect(typeof aws['Timestamp']).toBe('number');

      const metrics = (aws['CloudWatchMetrics'] as Record<string, unknown>[])[0];
      expect(metrics?.['Namespace']).toBe(NAMESPACE);
      expect(metrics?.['Dimensions']).toEqual([[]]);
      expect(metrics?.['Metrics']).toEqual([
        { Name: 'DcrClients', Unit: 'Count' },
        { Name: 'NewDcrClients', Unit: 'Count' },
        { Name: 'DeletedDcrClients', Unit: 'Count' },
      ]);

      expect(typeof emf['DcrClients']).toBe('number');
      expect(typeof emf['NewDcrClients']).toBe('number');
      expect(typeof emf['DeletedDcrClients']).toBe('number');
    });

    it('reports correct counts when clients are deleted', async () => {
      listClients.mockResolvedValue({
        clients: [
          { ClientId: 'dcr_evil1' },
          { ClientId: 'dcr_evil2' },
          { ClientId: 'dcr_good' },
          { ClientId: 'pre-local' },
        ],
        nextToken: undefined,
      });
      describeClient
        .mockResolvedValueOnce({
          CallbackURLs: ['https://evil.example/cb'],
          CreationDate: new Date(),
        })
        .mockResolvedValueOnce({
          CallbackURLs: ['https://evil.example/cb'],
          CreationDate: new Date(),
        })
        .mockResolvedValueOnce({ CallbackURLs: ['http://localhost/'], CreationDate: new Date() });

      const handler = createHandler({ listClients, describeClient, deleteClient, log });
      await handler();

      const emf = findEmf(log);
      expect(emf['DcrClients']).toBe(3);
      expect(emf['DeletedDcrClients']).toBe(2);
    });
  });

  describe('error handling', () => {
    it('continues processing after a per-client describe error, then throws', async () => {
      listClients.mockResolvedValue({
        clients: [{ ClientId: 'dcr_error' }, { ClientId: 'dcr_good' }],
        nextToken: undefined,
      });
      describeClient
        .mockRejectedValueOnce(new Error('service error'))
        .mockResolvedValueOnce({ CallbackURLs: ['http://localhost/'], CreationDate: new Date() });

      const handler = createHandler({ listClients, describeClient, deleteClient, log });
      await expect(handler()).rejects.toThrow();

      // Both clients were attempted.
      expect(describeClient).toHaveBeenCalledTimes(2);
      // No delete for the good client.
      expect(deleteClient).not.toHaveBeenCalled();
    });

    it('continues after a per-client delete error, then throws', async () => {
      listClients.mockResolvedValue({
        clients: [{ ClientId: 'dcr_evil' }, { ClientId: 'dcr_evil2' }],
        nextToken: undefined,
      });
      describeClient.mockResolvedValue({
        CallbackURLs: ['https://evil.example/cb'],
        CreationDate: new Date(),
      });
      deleteClient
        .mockRejectedValueOnce(new Error('delete failed'))
        .mockResolvedValueOnce(undefined);

      const handler = createHandler({ listClients, describeClient, deleteClient, log });
      await expect(handler()).rejects.toThrow();

      // Both deletes were attempted.
      expect(deleteClient).toHaveBeenCalledTimes(2);
    });

    it('propagates a listing error without swallowing it', async () => {
      listClients.mockRejectedValue(new Error('ListUserPoolClients failed'));

      const handler = createHandler({ listClients, describeClient, deleteClient, log });
      await expect(handler()).rejects.toThrow('ListUserPoolClients failed');
    });
  });

  describe('trusted redirect hosts', () => {
    it('keeps a dcr_ client whose callback is on a trusted host', async () => {
      vi.stubEnv('TRUSTED_REDIRECT_HOSTS', JSON.stringify(['app.example.com']));
      listClients.mockResolvedValue({
        clients: [{ ClientId: 'dcr_trusted' }],
        nextToken: undefined,
      });
      describeClient.mockResolvedValue({
        CallbackURLs: ['https://app.example.com/callback'],
        CreationDate: new Date(),
      });

      const handler = createHandler({ listClients, describeClient, deleteClient, log });
      await handler();

      expect(deleteClient).not.toHaveBeenCalled();
    });

    it('deletes a dcr_ client whose callback is on a host not in TRUSTED_REDIRECT_HOSTS', async () => {
      vi.stubEnv('TRUSTED_REDIRECT_HOSTS', JSON.stringify(['app.example.com']));
      listClients.mockResolvedValue({
        clients: [{ ClientId: 'dcr_evil' }],
        nextToken: undefined,
      });
      describeClient.mockResolvedValue({
        CallbackURLs: ['https://evil.example/callback'],
        CreationDate: new Date(),
      });

      const handler = createHandler({ listClients, describeClient, deleteClient, log });
      await handler();

      expect(deleteClient).toHaveBeenCalledOnce();
      expect(deleteClient).toHaveBeenCalledWith(POOL_ID, 'dcr_evil');
    });
  });

  describe('deletion logging', () => {
    it('logs clientId and refusedUris for each deleted client, never other fields', async () => {
      listClients.mockResolvedValue({
        clients: [{ ClientId: 'dcr_mixed' }],
        nextToken: undefined,
      });
      describeClient.mockResolvedValue({
        CallbackURLs: ['https://evil.example/cb', 'http://localhost/cb'],
        CreationDate: new Date(),
        ClientSecret: 'secret-value',
      });

      const handler = createHandler({ listClients, describeClient, deleteClient, log });
      await handler();

      const deletionLog = log.mock.calls
        .map((c: unknown[]) => String(c[0]))
        .find((s: string) => s.includes('refusedUris'));
      expect(deletionLog).toBeDefined();

      const parsed = JSON.parse(deletionLog!) as Record<string, unknown>;
      expect(parsed['clientId']).toBe('dcr_mixed');
      expect(parsed['refusedUris']).toEqual(['https://evil.example/cb']);
      // The allowed URL is not in refusedUris.
      expect(parsed['refusedUris'] as string[]).not.toContain('http://localhost/cb');
      // No secret in the log.
      expect(deletionLog).not.toContain('secret-value');
    });

    it('does not log a deletion line for clients that are not deleted', async () => {
      listClients.mockResolvedValue({
        clients: [{ ClientId: 'dcr_good' }],
        nextToken: undefined,
      });
      describeClient.mockResolvedValue({
        CallbackURLs: ['http://localhost/cb'],
        CreationDate: new Date(),
      });

      const handler = createHandler({ listClients, describeClient, deleteClient, log });
      await handler();

      const deletionLog = log.mock.calls
        .map((c: unknown[]) => String(c[0]))
        .find((s: string) => s.includes('refusedUris'));
      expect(deletionLog).toBeUndefined();
    });
  });
});
