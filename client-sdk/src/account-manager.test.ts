import { describe, expect, it, vi } from 'vitest';

import { AccountManager } from './account-manager';
import { Encryption } from './crypto/encryption';
import type { Session, StoredIdentity } from './local/database';

class InMemoryAccountStorage {
  readonly identities = new Map<string, StoredIdentity>();
  readonly keys = new Map<string, { salt: string; encryptedPrivateKey: string }>();
  readonly sessions = new Map<string, Session>();

  async listIdentities(): Promise<StoredIdentity[]> {
    return Array.from(this.identities.values());
  }

  async loadIdentity(id: string): Promise<StoredIdentity | null> {
    return this.identities.get(id) ?? null;
  }

  async loadKeys(userId: string): Promise<{ salt: string; encryptedPrivateKey: string } | null> {
    return this.keys.get(userId) ?? null;
  }

  async getSession(userId?: string): Promise<Session | null> {
    if (userId) {
      return this.sessions.get(userId) ?? null;
    }

    return this.sessions.values().next().value ?? null;
  }

  async storeSession(session: Session): Promise<void> {
    this.sessions.set(session.userId, session);
  }

  async clearSession(userId?: string): Promise<void> {
    if (userId) {
      this.sessions.delete(userId);
      return;
    }

    this.sessions.clear();
  }

  async deleteIdentity(id: string): Promise<void> {
    this.identities.delete(id);
    this.sessions.delete(id);
  }

  async deleteKeys(userId: string): Promise<void> {
    this.keys.delete(userId);
  }
}

describe('AccountManager', () => {
  it('works against generic runtime storage instead of browser-only LocalDatabase', async () => {
    const storage = new InMemoryAccountStorage();
    storage.identities.set('user-1', {
      id: 'user-1',
      publicKey: 'public-key',
      encryptedPrivateKey: 'encrypted-private-key',
      recoveryPhraseHash: 'hash',
      createdAt: 100,
      lastUpdated: 200,
      devices: [{ id: 'device-1', name: 'Phone', publicKey: 'pk', addedAt: 1, lastSeen: 2 }],
    });
    storage.keys.set('user-1', {
      salt: 'c2FsdA==',
      encryptedPrivateKey: 'encrypted-private-key',
    });

    const accounts = new AccountManager(storage, {
      estimateStorageSize: async () => 4096,
    });

    const listed = await accounts.listAccounts();
    expect(listed).toHaveLength(1);
    expect(listed[0]).toMatchObject({
      id: 'user-1',
      deviceCount: 1,
      storageSizeBytes: 4096,
      isCurrent: false,
    });

    const risk = await accounts.getDeletionRisk('user-1');
    expect(risk.level).toBe('critical');

    await storage.storeSession({ userId: 'user-1', expiresAt: Date.now() + 60_000 });
    await storage.storeSession({ userId: 'user-2', expiresAt: Date.now() + 60_000 });

    await accounts.deleteAccount('user-1');
    expect(await storage.loadIdentity('user-1')).toBeNull();
    expect(await storage.loadKeys('user-1')).toBeNull();
    expect(await storage.getSession('user-2')).toEqual(expect.objectContaining({ userId: 'user-2' }));
  });

  it('delegates account switches to the runtime owner after verifying the passphrase', async () => {
    const storage = new InMemoryAccountStorage();
    const encryption = new Encryption();
    const passphrase = 'correct horse battery staple galaxy lantern';
    const salt = encryption.generateSalt();
    const { localKey } = await encryption.deriveKeys(passphrase, salt);
    const encryptedPrivateKey = await encryption.encrypt('private-key-seed', localKey);
    const onSwitchAccount = vi.fn(async () => undefined);

    storage.identities.set('user-2', {
      id: 'user-2',
      publicKey: 'public-key-2',
      encryptedPrivateKey,
      recoveryPhraseHash: 'hash-2',
      createdAt: 100,
      lastUpdated: 200,
      devices: [{ id: 'device-2', name: 'Laptop', publicKey: 'pk-2', addedAt: 1, lastSeen: 2 }],
    });
    storage.keys.set('user-2', {
      salt,
      encryptedPrivateKey,
    });

    const accounts = new AccountManager(storage, { onSwitchAccount });

    await accounts.switchToAccount('user-2', passphrase);

    expect(onSwitchAccount).toHaveBeenCalledWith('user-2', passphrase);
    expect(await storage.getSession('user-2')).toBeNull();
  });
});
