import type { Session, StoredIdentity } from '../local/database';
import type {
  PlatformIdentityStore,
  PlatformSessionStore,
} from '../platform/runtime';
import type { AsyncKeyValueStorage } from '../storage/async-key-value';
import { getSessionSortRank, nextSessionUpdatedAt } from '../utils/session-recency';

interface StoredKeysRecord {
  userId: string;
  salt: string;
  encryptedPrivateKey: string;
  encryptedDataKey?: string;
  localKey?: string;
}

interface PersistedAuthState {
  identities: Record<string, StoredIdentity>;
  keys: Record<string, StoredKeysRecord>;
  sessions: Record<string, Session>;
}

function assertNoPlaintextSessionSecrets(session: Session): void {
  if (session.token || session.sessionId || session.encryptionKey) {
    throw new Error('KeyValueAuthDatabase refuses to persist plaintext session secrets; store sealed session values instead');
  }
}

export interface KeyValueAuthDatabaseConfig {
  storage: AsyncKeyValueStorage;
  namespace?: string;
}

export class KeyValueAuthDatabase implements PlatformIdentityStore<StoredIdentity>, PlatformSessionStore<Session> {
  private readonly storage: AsyncKeyValueStorage;
  private readonly stateKey: string;
  private writeChain: Promise<void> = Promise.resolve();

  constructor(config: KeyValueAuthDatabaseConfig) {
    this.storage = config.storage;
    this.stateKey = `${config.namespace ?? 'decentralised-db'}:auth-state:v1`;
  }

  async init(): Promise<void> {
    await this.readState();
  }

  async storeIdentity(identity: StoredIdentity): Promise<void> {
    await this.updateState((state) => {
      state.identities[identity.id] = identity;
    });
  }

  async loadIdentity(id: string): Promise<StoredIdentity | null> {
    const state = await this.readState();
    return state.identities[id] ?? null;
  }

  async listIdentities(): Promise<StoredIdentity[]> {
    const state = await this.readState();
    return Object.values(state.identities);
  }

  async findIdentityByRecoveryPhraseHash(recoveryPhraseHash: string): Promise<StoredIdentity | null> {
    const identities = await this.listIdentities();
    return identities.find((identity) => identity.recoveryPhraseHash === recoveryPhraseHash) ?? null;
  }

  async hasIdentity(): Promise<boolean> {
    const state = await this.readState();
    return Object.keys(state.identities).length > 0;
  }

  async storeKeys(userId: string, keys: Omit<StoredKeysRecord, 'userId'>): Promise<void> {
    await this.updateState((state) => {
      state.keys[userId] = {
        userId,
        ...keys,
      };
    });
  }

  async loadKeys(userId: string): Promise<StoredKeysRecord | null> {
    const state = await this.readState();
    return state.keys[userId] ?? null;
  }

  async storeSession(session: Session): Promise<void> {
    assertNoPlaintextSessionSecrets(session);
    const now = Date.now();
    const currentActiveSession = await this.getSession();
    const persistedSession: Session = {
      ...session,
      updatedAt: nextSessionUpdatedAt(session, currentActiveSession, now),
    };

    await this.updateState((state) => {
      state.sessions[persistedSession.userId] = persistedSession;
    });
  }

  async getSession(userId?: string): Promise<Session | null> {
    const state = await this.readState();
    const now = Date.now();

    if (userId) {
      const session = state.sessions[userId];
      return session && session.expiresAt > now && state.identities[session.userId] ? session : null;
    }

    const activeSessions = Object.values(state.sessions)
      .filter((session) => session.expiresAt > now)
      .sort((left, right) => getSessionSortRank(right, now) - getSessionSortRank(left, now));

    for (const session of activeSessions) {
      if (state.identities[session.userId]) {
        return session;
      }
    }

    return null;
  }

  async clearSession(userId?: string): Promise<void> {
    await this.updateState((state) => {
      if (userId) {
        delete state.sessions[userId];
        return;
      }

      state.sessions = {};
    });
  }

  async deleteIdentity(id: string): Promise<void> {
    await this.updateState((state) => {
      delete state.identities[id];
      delete state.sessions[id];
    });
  }

  async deleteKeys(userId: string): Promise<void> {
    await this.updateState((state) => {
      delete state.keys[userId];
    });
  }

  private async readState(): Promise<PersistedAuthState> {
    const raw = await this.storage.getItem(this.stateKey);
    if (!raw) {
      return {
        identities: {},
        keys: {},
        sessions: {},
      };
    }

    const parsed = JSON.parse(raw) as Partial<PersistedAuthState>;
    return {
      identities: parsed.identities ?? {},
      keys: parsed.keys ?? {},
      sessions: parsed.sessions ?? {},
    };
  }

  private async updateState(mutator: (state: PersistedAuthState) => void): Promise<void> {
    const updateTask = this.writeChain.catch(() => undefined).then(async () => {
      const state = await this.readState();
      mutator(state);
      await this.storage.setItem(this.stateKey, JSON.stringify(state));
    });
    this.writeChain = updateTask.then(() => undefined, () => undefined);
    await updateTask;
  }
}
