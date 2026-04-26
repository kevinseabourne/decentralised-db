import { describe, expect, it, vi } from 'vitest';

import { buildUploadFormData, CloudSync } from './cloud-sync';

describe('buildUploadFormData', () => {
  it('accepts native mobile upload descriptors', () => {
    const formData = buildUploadFormData({
      uri: 'file:///tmp/report.pdf',
      type: 'application/pdf',
    });

    expect(formData).toBeInstanceOf(FormData);
    expect(formData.get('file')).not.toBeNull();
  });

  it('accepts browser blobs', () => {
    const formData = buildUploadFormData(new Blob(['hello'], { type: 'text/plain' }));
    expect(formData.get('file')).toBeInstanceOf(Blob);
  });
});

describe('CloudSync auth/session boundaries', () => {
  it('rejects insecure non-loopback HTTP endpoints', () => {
    expect(() => new CloudSync('http://cloud.example.com')).toThrow(
      'CloudSync requires an https:// endpoint or an http:// loopback endpoint'
    );
  });

  it('persists and reuses generated device ids across auth requests', async () => {
    const storage = new Map<string, string>();
    const deviceIdStorage = {
      async getItem(key: string) {
        return storage.get(key) ?? null;
      },
      async setItem(key: string, value: string) {
        storage.set(key, value);
      },
      async removeItem(key: string) {
        storage.delete(key);
      },
    };
    const fetchMock = vi.fn(async (url: string | URL | Request, _init?: RequestInit) => {
      if (String(url).endsWith('/api/auth/challenge')) {
        return new Response(JSON.stringify({ challengeId: 'challenge-1', challenge: 'sign-me', expiresAt: Date.now() + 60_000 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      return new Response(JSON.stringify({ token: 'token', sessionId: 'session', userId: 'user-1' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });
    vi.stubGlobal('fetch', fetchMock);

    try {
      const firstSync = new CloudSync('http://localhost:8787', { deviceIdStorage });
      await firstSync.register({ userId: 'user-1', publicKey: 'public', authPublicKey: 'auth' }, async () => 'signature');
      const storedDeviceId = storage.get('decentralizeddb_device_id');
      expect(storedDeviceId).toMatch(/^device_/);

      const secondSync = new CloudSync('http://localhost:8787', { deviceIdStorage });
      await secondSync.register({ userId: 'user-1', publicKey: 'public', authPublicKey: 'auth' }, async () => 'signature');

      const challengeBodies = fetchMock.mock.calls
        .filter(([url]) => String(url).endsWith('/api/auth/challenge'))
        .map(([, init]) => JSON.parse(String(init?.body)) as { deviceId: string });
      expect(challengeBodies.map(body => body.deviceId)).toEqual([storedDeviceId, storedDeviceId]);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('rejects auth responses for a different user id', async () => {
    const fetchMock = vi.fn(async (url: string | URL | Request) => {
      if (String(url).endsWith('/api/auth/challenge')) {
        return new Response(JSON.stringify({ challengeId: 'challenge-1', challenge: 'sign-me', expiresAt: Date.now() + 60_000 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      return new Response(JSON.stringify({ token: 'token', sessionId: 'session', userId: 'attacker' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });
    vi.stubGlobal('fetch', fetchMock);

    try {
      const sync = new CloudSync('http://localhost:8787');
      await expect(
        sync.register({ userId: 'user-1', publicKey: 'public', authPublicKey: 'auth' }, async () => 'signature')
      ).rejects.toThrow('Cloud registration returned a different userId than requested');
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('returns an empty result on non-ok or malformed cloud find responses', async () => {
    const sync = new CloudSync('http://localhost:8787');

    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('server unavailable', { status: 503 })));
    try {
      await expect(sync.find('notes', {}, 'token')).resolves.toEqual([]);
    } finally {
      vi.unstubAllGlobals();
    }

    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('{not-json', { status: 200 })));
    try {
      await expect(sync.find('notes', {}, 'token')).resolves.toEqual([]);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe('CloudSync write failures', () => {
  it('throws when document creates fail remotely', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('{}', { status: 503 })));

    try {
      const sync = new CloudSync('http://localhost:8787');
      await expect(sync.create({
        id: 'doc-1',
        collection: 'notes',
        data: { title: 'hello' },
      }, 'token')).rejects.toThrow('Cloud document create failed with status 503');
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('throws when document updates fail remotely', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('{}', { status: 409 })));

    try {
      const sync = new CloudSync('http://localhost:8787');
      await expect(sync.update({
        id: 'doc-1',
        collection: 'notes',
        data: { title: 'hello' },
      }, 'token')).rejects.toThrow('Cloud document update failed with status 409');
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('throws when document deletes fail remotely', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('{}', { status: 500 })));

    try {
      const sync = new CloudSync('http://localhost:8787');
      await expect(sync.delete({
        id: 'doc-1',
        collection: 'notes',
      }, 'token')).rejects.toThrow('Cloud document delete failed with status 500');
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
