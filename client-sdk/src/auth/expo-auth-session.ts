import { AuthManager, type IdentitySummary } from './auth-manager';
import { KeyValueAuthDatabase } from './key-value-auth-database';
import { Encryption } from '../crypto/encryption';
import { CloudSync } from '../sync/cloud-sync';
import type { Session as StoredSession } from '../local/database';
import type { AsyncKeyValueStorage } from '../storage/async-key-value';

const DEFAULT_SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const DEFAULT_CLOUD_SESSION_TTL_MS = 60 * 60 * 1000;

export interface ExpoAuthSessionClientConfig {
  storage: AsyncKeyValueStorage;
  name?: string;
  cloudEndpoint?: string;
  isOnline?: () => boolean;
  deviceId?: string;
  sessionTtlMs?: number;
}

export interface ExpoAuthUser {
  id: string;
  publicKey: string;
  recoveryPhrase: string;
  syncEnabled: boolean;
}

export interface ExpoAuthSession {
  userId: string;
  publicKey: string;
  token?: string;
  sessionId?: string;
  expiresAt: number;
  isOnline: boolean;
  syncEnabled: boolean;
}

interface ActiveSessionRecord {
  userId: string;
  token?: string;
  sessionId?: string;
  expiresAt: number;
}

export class ExpoAuthSessionClient {
  private readonly database: KeyValueAuthDatabase;
  private readonly auth: AuthManager;
  private readonly encryption: Encryption;
  private readonly cloud?: CloudSync;
  private readonly sessionTtlMs: number;
  private readonly onlineDetector?: () => boolean;
  private activeSessionCache: ActiveSessionRecord | null = null;
  private initialized = false;

  constructor(config: ExpoAuthSessionClientConfig) {
    this.database = new KeyValueAuthDatabase({
      storage: config.storage,
      namespace: config.name ?? 'decentralised-db',
    });
    this.auth = new AuthManager(this.database, {
      name: config.name,
      encryption: true,
    });
    this.encryption = new Encryption();
    this.sessionTtlMs = config.sessionTtlMs ?? DEFAULT_SESSION_TTL_MS;
    this.onlineDetector = config.isOnline;

    const cloudEndpoint = config.cloudEndpoint?.trim() || undefined;
    if (cloudEndpoint) {
      this.cloud = new CloudSync(cloudEndpoint, {
        deviceId: config.deviceId,
        deviceIdStorage: config.storage,
        deviceIdStorageKey: `${config.name ?? 'decentralised-db'}:device-id`,
        isOnline: config.isOnline,
      });
    }
  }

  async connect(): Promise<void> {
    if (this.initialized) {
      return;
    }

    await this.database.init();
    this.initialized = true;
  }

  async createIdentity(passphrase: string): Promise<ExpoAuthUser> {
    await this.connect();
    const validation = this.auth.validatePassphrase(passphrase);
    if (!validation.valid) {
      throw new Error(`Weak passphrase: ${validation.suggestions.join(', ')}`);
    }

    const identity = await this.auth.createIdentity(passphrase);
    await this.persistLocalSession(identity.id);
    await this.establishCloudSession(identity.id, identity.publicKey);

    return {
      id: identity.id,
      publicKey: identity.publicKey,
      recoveryPhrase: identity.recoveryPhrase,
      syncEnabled: !!this.cloud,
    };
  }

  async loadIdentity(passphrase: string, identityId?: string): Promise<ExpoAuthSession> {
    await this.connect();
    const identity = await this.auth.loadIdentity(passphrase, identityId);
    if (!identity) {
      throw new Error('No identity found - create one first');
    }

    const existingSession = await this.database.getSession(identity.id);
    await this.persistLocalSession(identity.id, { existingSession });
    await this.establishCloudSession(identity.id, identity.publicKey);

    return this.buildSession(identity.id, identity.publicKey);
  }

  async recoverIdentity(recoveryPhrase: string, newPassphrase: string): Promise<ExpoAuthUser> {
    await this.connect();
    const identity = await this.auth.recoverIdentity(recoveryPhrase, newPassphrase);
    await this.persistLocalSession(identity.id);
    await this.establishCloudSession(identity.id, identity.publicKey);

    return {
      id: identity.id,
      publicKey: identity.publicKey,
      recoveryPhrase: '',
      syncEnabled: !!this.cloud,
    };
  }

  async hasIdentity(): Promise<boolean> {
    await this.connect();
    return this.auth.hasIdentity();
  }

  async listIdentities(): Promise<IdentitySummary[]> {
    await this.connect();
    return this.auth.listIdentities();
  }

  async getSession(identityId?: string): Promise<ExpoAuthSession | null> {
    await this.connect();
    const session = await this.getActiveSession(identityId);
    if (!session) {
      return null;
    }

    const identity = await this.database.loadIdentity(session.userId);
    if (!identity) {
      return null;
    }

    return this.buildSession(identity.id, identity.publicKey, session);
  }

  async refreshSession(identityId?: string): Promise<ExpoAuthSession | null> {
    await this.connect();
    const session = await this.ensureCloudSession(identityId);
    if (!session) {
      return null;
    }

    const identity = await this.database.loadIdentity(session.userId);
    if (!identity) {
      return null;
    }

    return this.buildSession(identity.id, identity.publicKey, session);
  }

  async logout(identityId?: string): Promise<void> {
    await this.connect();
    const targetUserId = identityId ?? this.activeSessionCache?.userId ?? (await this.database.getSession())?.userId;
    if (!targetUserId) {
      return;
    }

    await this.database.clearSession(targetUserId);
    if (this.activeSessionCache?.userId === targetUserId) {
      this.activeSessionCache = null;
    }
    this.auth.clearRuntimeSecrets(targetUserId);
  }

  private async buildSession(
    userId: string,
    publicKey: string,
    existingSession?: ActiveSessionRecord | null,
  ): Promise<ExpoAuthSession> {
    const session = existingSession ?? await this.getActiveSession(userId);

    return {
      userId,
      publicKey,
      token: session?.token,
      sessionId: session?.sessionId,
      expiresAt: session?.expiresAt ?? Date.now() + this.sessionTtlMs,
      isOnline: !!(session?.token && this.isOnline()),
      syncEnabled: !!this.cloud,
    };
  }

  private async establishCloudSession(userId: string, publicKey: string): Promise<void> {
    if (!this.cloud || !this.isOnline()) {
      return;
    }

    try {
      const existingSession = await this.getActiveSession(userId);
      const existingToken =
        existingSession?.userId === userId &&
        typeof existingSession.token === 'string' &&
        existingSession.expiresAt > Date.now()
          ? existingSession.token
          : undefined;
      const authPublicKey = await this.auth.getCloudAuthPublicKey(userId);
      const cloudResponse = await this.cloud.register(
        { userId, publicKey, authPublicKey },
        (challenge) => this.auth.signCloudChallenge(userId, challenge),
        existingToken,
      );

      await this.persistLocalSession(userId, {
        token: cloudResponse.token,
        sessionId: cloudResponse.sessionId,
        expiresAt: Date.now() + DEFAULT_CLOUD_SESSION_TTL_MS,
      });
    } catch {
      // Expo apps should stay usable offline if the cloud lane is unavailable.
    }
  }

  private async persistLocalSession(
    userId: string,
    options: {
      existingSession?: StoredSession | ActiveSessionRecord | null;
      token?: string;
      sessionId?: string;
      expiresAt?: number;
    } = {},
  ): Promise<StoredSession> {
    const reusableSession = options.existingSession?.userId === userId ? options.existingSession : null;
    const token = options.token ?? reusableSession?.token;
    const sessionId = options.sessionId ?? reusableSession?.sessionId;
    const expiresAt = options.expiresAt ?? reusableSession?.expiresAt ?? Date.now() + this.sessionTtlMs;
    const sessionKey = this.auth.getLocalEncryptionKey(userId);
    const persistedSession = reusableSession as StoredSession | null;
    const sealedToken = persistedSession?.sealedToken;
    const sealedSessionId = persistedSession?.sealedSessionId;

    const resolvedToken = token ?? (
      sessionKey && typeof sealedToken === 'string'
        ? await this.unsealSessionValue(sealedToken, sessionKey).catch(() => undefined)
        : undefined
    );
    const resolvedSessionId = sessionId ?? (
      sessionKey && typeof sealedSessionId === 'string'
        ? await this.unsealSessionValue(sealedSessionId, sessionKey).catch(() => undefined)
        : undefined
    );

    if (!sessionKey && (resolvedToken || resolvedSessionId)) {
      throw new Error('Authenticated session cannot be persisted without a local session sealing key');
    }

    const session: StoredSession = {
      userId,
      expiresAt,
    };

    if (sessionKey && resolvedToken) {
      session.sealedToken = await this.sealSessionValue(resolvedToken, sessionKey);
    }
    if (sessionKey && resolvedSessionId) {
      session.sealedSessionId = await this.sealSessionValue(resolvedSessionId, sessionKey);
    }

    await this.database.storeSession(session);
    this.activeSessionCache = {
      userId,
      token: resolvedToken,
      sessionId: resolvedSessionId,
      expiresAt,
    };
    return session;
  }

  private async getActiveSession(userId?: string): Promise<ActiveSessionRecord | null> {
    const cachedSession = this.resolveRuntimeSession(this.activeSessionCache);
    if (cachedSession) {
      this.activeSessionCache = cachedSession;
      if (!userId || cachedSession.userId === userId) {
        return cachedSession;
      }
    }

    const storedSession = await this.database.getSession(userId);
    if (!storedSession) {
      if (!userId) {
        this.activeSessionCache = null;
      }
      return null;
    }

    const resolvedSession = await this.resolveStoredSession(storedSession);
    this.activeSessionCache = this.resolveRuntimeSession(resolvedSession);
    return this.activeSessionCache;
  }

  private resolveRuntimeSession(session: ActiveSessionRecord | null): ActiveSessionRecord | null {
    if (!session) {
      return null;
    }

    if (session.expiresAt > Date.now()) {
      return session;
    }

    return null;
  }

  private async ensureCloudSession(userId?: string): Promise<ActiveSessionRecord | null> {
    const session = await this.getActiveSession(userId);
    if (!this.cloud || !this.isOnline()) {
      return session;
    }

    if (session?.token && session.expiresAt > Date.now()) {
      return session;
    }

    if (!session || !this.auth.getLocalEncryptionKey(session.userId)) {
      return session;
    }

    const identity = await this.database.loadIdentity(session.userId);
    if (!identity) {
      return session;
    }

    await this.establishCloudSession(identity.id, identity.publicKey);
    return this.getActiveSession(identity.id);
  }

  private async resolveStoredSession(storedSession: StoredSession): Promise<ActiveSessionRecord> {
    const sessionKey = this.auth.getLocalEncryptionKey(storedSession.userId);
    let token = sessionKey && typeof storedSession.token === 'string' ? storedSession.token : undefined;
    let sessionId = sessionKey && typeof storedSession.sessionId === 'string' ? storedSession.sessionId : undefined;

    if (sessionKey) {
      if (!token && storedSession.sealedToken) {
        token = await this.unsealSessionValue(storedSession.sealedToken, sessionKey).catch(() => undefined);
      }
      if (!sessionId && storedSession.sealedSessionId) {
        sessionId = await this.unsealSessionValue(storedSession.sealedSessionId, sessionKey).catch(() => undefined);
      }
    }

    return {
      userId: storedSession.userId,
      token,
      sessionId,
      expiresAt: storedSession.expiresAt,
    };
  }

  private async sealSessionValue(value: string, sessionKey: string): Promise<string> {
    return this.encryption.encrypt(value, sessionKey);
  }

  private async unsealSessionValue(value: string, sessionKey: string): Promise<string> {
    const unsealed = await this.encryption.decrypt(value, sessionKey);
    if (typeof unsealed !== 'string') {
      throw new Error('Sealed session value did not decrypt to a string');
    }
    return unsealed;
  }

  private isOnline(): boolean {
    if (this.onlineDetector) {
      return this.onlineDetector();
    }

    return true;
  }
}
