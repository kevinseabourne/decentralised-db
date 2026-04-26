/**
 * Web3-Style Authentication Manager
 * Passphrase + 24-Word Recovery Phrase (BIP39-compatible)
 * 24 words = 256-bit entropy for maximum security
 * NO email/password - pure Web3 identity
 */

import { entropyToMnemonic, validateMnemonic } from 'bip39';
import { getPublicKeyAsync, hashes as ed25519Hashes, signAsync } from '@noble/ed25519';
import { pbkdf2Async } from '@noble/hashes/pbkdf2.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';

import type { Session as StoredSession, StoredIdentity } from '../local/database';
import { Encryption } from '../crypto/encryption';
import { base64ToBytes, bytesToBase64, bytesToHex } from '../utils/base64';
import { getRandomBytes } from '../utils/runtime-crypto';

ed25519Hashes.sha512 = ed25519Hashes.sha512 ?? ((message) => sha512(message));
ed25519Hashes.sha512Async = ed25519Hashes.sha512Async ?? (async (message) => sha512(message));

export interface AuthDatabase {
  storeIdentity(identity: StoredIdentity): Promise<void>;
  storeKeys(userId: string, keys: any): Promise<void>;
  findIdentityByRecoveryPhraseHash(recoveryPhraseHash: string): Promise<StoredIdentity | null>;
  loadIdentity(id: string): Promise<StoredIdentity | null>;
  loadKeys(userId: string): Promise<any>;
  hasIdentity(): Promise<boolean>;
  listIdentities(): Promise<StoredIdentity[]>;
  getSession(userId?: string): Promise<StoredSession | null>;
}

export interface Identity {
  id: string;
  publicKey: string;
  recoveryPhrase: string;  // 24 words (BIP39)
  createdAt: number;
}

export interface AuthConfig {
  name?: string;
  encryption?: boolean;
}

export interface IdentitySummary {
  id: string;
  publicKey: string;
  createdAt: number;
  displayName?: string;
}

export class AuthManager {
  private db: AuthDatabase;
  private encryption: Encryption;
  private config: AuthConfig;
  private activeLocalKeys = new Map<string, string>();
  private activeSigningSeeds = new Map<string, string>();

  constructor(db: AuthDatabase, config: AuthConfig) {
    this.db = db;
    this.encryption = new Encryption();
    this.config = config;
  }

  /**
   * Create new Web3 identity with passphrase
   * Returns 24-word recovery phrase (MUST be saved by user!)
   */
  async createIdentity(passphrase: string): Promise<Identity> {
    // Validate passphrase strength
    if (passphrase.length < 12) {
      throw new Error('Passphrase must be at least 12 characters (recommend 5-7 words)');
    }

    // Generate recovery phrase first - this is the stable source of truth.
    const recoveryPhrase = this.generateRecoveryPhrase();
    const identityMaterial = await this.deriveIdentityMaterial(recoveryPhrase);

    // Generate a passphrase-derived wrapping key for local unlock.
    const salt = this.encryption.generateSalt();
    const keys = await this.encryption.deriveKeys(passphrase, salt);
    const encryptedPrivateKey = await this.encryption.encrypt(
      identityMaterial.privateKey,
      keys.localKey
    );
    const encryptedDataKey = await this.encryption.encrypt(
      identityMaterial.dataKey,
      keys.localKey
    );

    // Store identity locally
    const identity: StoredIdentity = {
      id: identityMaterial.id,
      publicKey: identityMaterial.publicKey,
      encryptedPrivateKey,
      recoveryPhraseHash: identityMaterial.recoveryPhraseHash,
      createdAt: Date.now(),
      lastUpdated: Date.now(),
      devices: []
    };

    await this.db.storeIdentity(identity);
    await this.db.storeKeys(identity.id, {
      salt,
      encryptedPrivateKey,
      encryptedDataKey
    });
    this.activeLocalKeys.set(identity.id, identityMaterial.dataKey);
    this.activeSigningSeeds.set(identity.id, identityMaterial.privateKey);

    return {
      id: identity.id,
      publicKey: identity.publicKey,
      recoveryPhrase, // USER MUST SAVE THIS!
      createdAt: identity.createdAt
    };
  }

  /**
   * Recover identity from 24-word recovery phrase
   * Set new passphrase
   */
  async recoverIdentity(recoveryPhrase: string, newPassphrase: string): Promise<Identity> {
    // Validate recovery phrase format
    const normalizedPhrase = this.normalizeRecoveryPhrase(recoveryPhrase);
    const words = normalizedPhrase.split(' ');
    if (words.length !== 24) {
      throw new Error('Recovery phrase must be exactly 24 words');
    }

    if (!validateMnemonic(normalizedPhrase)) {
      throw new Error('Recovery phrase must be a valid 24-word BIP39 mnemonic');
    }

    // Validate new passphrase strength
    if (newPassphrase.length < 12) {
      throw new Error('Passphrase must be at least 12 characters');
    }

    const identityMaterial = await this.deriveIdentityMaterial(normalizedPhrase);
    const existingByRecoveryHash = await this.db.findIdentityByRecoveryPhraseHash(identityMaterial.recoveryPhraseHash);

    if (existingByRecoveryHash && existingByRecoveryHash.id !== identityMaterial.id) {
      throw new Error(
        'This identity was created with a legacy SDK build and cannot be recovered automatically. Use an existing signed-in device to migrate it.'
      );
    }

    const existingIdentity = existingByRecoveryHash ?? await this.db.loadIdentity(identityMaterial.id);
    const salt = this.encryption.generateSalt();
    const keys = await this.encryption.deriveKeys(newPassphrase, salt);
    const encryptedPrivateKey = await this.encryption.encrypt(
      identityMaterial.privateKey,
      keys.localKey
    );
    const encryptedDataKey = await this.encryption.encrypt(
      identityMaterial.dataKey,
      keys.localKey
    );

    const restoredIdentity: StoredIdentity = {
      id: identityMaterial.id,
      publicKey: identityMaterial.publicKey,
      encryptedPrivateKey,
      recoveryPhraseHash: identityMaterial.recoveryPhraseHash,
      createdAt: existingIdentity?.createdAt ?? Date.now(),
      displayName: existingIdentity?.displayName,
      lastUpdated: Date.now(),
      devices: existingIdentity?.devices ?? []
    };

    await this.db.storeIdentity(restoredIdentity);
    await this.db.storeKeys(restoredIdentity.id, {
      salt,
      encryptedPrivateKey,
      encryptedDataKey
    });
    this.activeLocalKeys.set(restoredIdentity.id, identityMaterial.dataKey);
    this.activeSigningSeeds.set(restoredIdentity.id, identityMaterial.privateKey);

    return {
      id: restoredIdentity.id,
      publicKey: restoredIdentity.publicKey,
      recoveryPhrase: normalizedPhrase,
      createdAt: restoredIdentity.createdAt,
    };
  }

  /**
   * Load identity with passphrase (login)
   */
  async loadIdentity(passphrase: string, identityId?: string): Promise<Identity | null> {
    const resolvedIdentityId = await this.resolveIdentityId(identityId);
    if (!resolvedIdentityId) {
      return null;
    }
    
    // Load stored keys
    const storedKeys = await this.db.loadKeys(resolvedIdentityId);
    if (!storedKeys) {
      throw new Error('Identity keys not found');
    }
    
    // Derive keys from passphrase using stored salt
    const derivedKeys = await this.encryption.deriveKeys(passphrase, storedKeys.salt);
    
    // Verify passphrase by attempting to decrypt private key
    try {
      const privateKeySeed = await this.encryption.decrypt(storedKeys.encryptedPrivateKey, derivedKeys.localKey);
      this.activeSigningSeeds.set(resolvedIdentityId, privateKeySeed);
    } catch (error) {
      throw new Error('Invalid passphrase');
    }

    const dataKey = storedKeys.encryptedDataKey
      ? await this.encryption.decrypt(storedKeys.encryptedDataKey, derivedKeys.localKey)
      : storedKeys.localKey || derivedKeys.localKey;

    this.activeLocalKeys.set(resolvedIdentityId, dataKey);
    
    // Load identity data
    const identity = await this.db.loadIdentity(resolvedIdentityId);
    if (!identity) {
      throw new Error('Identity not found');
    }
    
    return {
      id: identity.id,
      publicKey: identity.publicKey,
      recoveryPhrase: '', // Don't return recovery phrase on login
      createdAt: identity.createdAt,
    };
  }

  async hasIdentity(): Promise<boolean> {
    return this.db.hasIdentity();
  }

  async listIdentities(): Promise<IdentitySummary[]> {
    const identities = await this.db.listIdentities();
    return identities
      .sort((left, right) => (right.lastUpdated || right.createdAt) - (left.lastUpdated || left.createdAt))
      .map(identity => ({
        id: identity.id,
        publicKey: identity.publicKey,
        createdAt: identity.createdAt,
        displayName: identity.displayName,
      }));
  }

  /**
   * Validate passphrase strength
   * Recommends 5-7 random words for security
   */
  validatePassphrase(passphrase: string): { valid: boolean; strength: string; suggestions: string[] } {
    const suggestions: string[] = [];
    let strength = 'weak';

    if (passphrase.length < 12) {
      suggestions.push('Use at least 12 characters');
      return { valid: false, strength, suggestions };
    }

    if (passphrase.length >= 20) {
      strength = 'strong';
    } else if (passphrase.length >= 16) {
      strength = 'medium';
    }

    // Check for word-based passphrase (recommended)
    const words = passphrase.trim().split(/\s+/);
    if (words.length >= 5 && words.length <= 7) {
      strength = 'strong';
      suggestions.push('Perfect! 5-7 random words is very secure');
    } else if (words.length < 5) {
      suggestions.push('Consider using 5-7 random words for better security');
    }

    return {
      valid: true,
      strength,
      suggestions
    };
  }

  getLocalEncryptionKey(identityId: string): string | null {
    return this.activeLocalKeys.get(identityId) || null;
  }

  async getCloudAuthPublicKey(identityId: string): Promise<string> {
    const signingSeed = this.activeSigningSeeds.get(identityId);
    if (!signingSeed) {
      throw new Error('Identity signing key is unavailable for this session');
    }

    const publicKey = await getPublicKeyAsync(this.base64ToBytes(signingSeed));
    return this.bytesToBase64(publicKey);
  }

  async signCloudChallenge(identityId: string, challenge: string): Promise<string> {
    const signingSeed = this.activeSigningSeeds.get(identityId);
    if (!signingSeed) {
      throw new Error('Identity signing key is unavailable for this session');
    }

    const signature = await signAsync(
      new TextEncoder().encode(challenge),
      this.base64ToBytes(signingSeed)
    );

    return this.bytesToBase64(signature);
  }

  clearRuntimeSecrets(identityId?: string): void {
    if (identityId) {
      this.activeLocalKeys.delete(identityId);
      this.activeSigningSeeds.delete(identityId);
      return;
    }

    this.activeLocalKeys.clear();
    this.activeSigningSeeds.clear();
  }

  /**
   * Generate 24-word recovery phrase (BIP39-compatible)
   * 24 words = 256-bit entropy for maximum security
   */
  private generateRecoveryPhrase(): string {
    return entropyToMnemonic(bytesToHex(getRandomBytes(32)));
  }

  private normalizeRecoveryPhrase(phrase: string): string {
    return phrase.trim().toLowerCase().replace(/\s+/g, ' ');
  }

  /**
   * Hash recovery phrase for verification (SHA-256)
   */
  private async hashRecoveryPhrase(phrase: string): Promise<string> {
    const encoder = new TextEncoder();
    const data = encoder.encode(this.normalizeRecoveryPhrase(phrase));
    return bytesToHex(sha256(data));
  }

  /**
   * Recovery phrase is the durable source of truth for identity and data keys.
   */
  private async deriveIdentityMaterial(recoveryPhrase: string): Promise<{
    id: string;
    publicKey: string;
    privateKey: string;
    dataKey: string;
    recoveryPhraseHash: string;
  }> {
    const normalizedPhrase = this.normalizeRecoveryPhrase(recoveryPhrase);
    const encoder = new TextEncoder();
    const bytes = await pbkdf2Async(
      sha256,
      encoder.encode(normalizedPhrase),
      encoder.encode('decentralised-db:identity:v1'),
      {
        c: 100000,
        dkLen: 96,
      },
    );
    const dataKey = bytesToBase64(bytes.slice(0, 32));
    const publicKey = bytesToBase64(bytes.slice(32, 64));
    const privateKey = bytesToBase64(bytes.slice(64, 96));
    const recoveryPhraseHash = await this.hashRecoveryPhrase(normalizedPhrase);
    const idHash = await this.hashRecoveryPhrase(`identity:${publicKey}`);

    return {
      id: `id_${idHash.slice(0, 32)}`,
      publicKey,
      privateKey,
      dataKey,
      recoveryPhraseHash,
    };
  }

  private async resolveIdentityId(identityId?: string): Promise<string | null> {
    if (identityId) {
      return identityId;
    }

    const currentSession = await this.db.getSession();
    if (currentSession?.userId) {
      const currentIdentity = await this.db.loadIdentity(currentSession.userId);
      if (currentIdentity) {
        return currentIdentity.id;
      }
    }

    const identities = await this.db.listIdentities();
    if (identities.length === 0) {
      return null;
    }

    if (identities.length === 1) {
      return identities[0].id;
    }

    throw new Error('Multiple identities found - call listIdentities() and provide identityId');
  }

  private bytesToBase64(bytes: Uint8Array): string {
    return bytesToBase64(bytes);
  }

  private base64ToBytes(value: string): Uint8Array {
    return base64ToBytes(value);
  }
}
