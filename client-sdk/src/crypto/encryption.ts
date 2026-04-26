/**
 * Zero-Knowledge Encryption Module
 * AES-256-GCM with cross-platform crypto primitives
 */

import { argon2idAsync } from '@noble/hashes/argon2.js';
import { gcm } from '@noble/ciphers/aes.js';
import { pbkdf2Async } from '@noble/hashes/pbkdf2.js';
import { sha256 } from '@noble/hashes/sha2.js';

import { base64ToBytes, bytesToBase64 } from '../utils/base64';
import { getRandomBytes } from '../utils/runtime-crypto';

export interface EncryptionKeys {
  localKey: string;      // For local storage encryption
  cloudKey: string;      // For cloud sync encryption
  publicKey: string;     // For P2P identity
  privateKey: string;    // For signing operations
}

type SaltDescriptor =
  | {
      algorithm: 'argon2id';
      encodedSalt: string;
      rawSalt: Uint8Array;
      version: number;
      memoryKiB: number;
      iterations: number;
      parallelism: number;
    }
  | {
      algorithm: 'pbkdf2-sha256';
      encodedSalt: string;
      legacySaltText: string;
      iterations: number;
    };

const ARGON2_SALT_PREFIX = 'argon2id$';
const ARGON2_VERSION = 1;
const ARGON2_MEMORY_KIB = 32 * 1024;
const ARGON2_ITERATIONS = 3;
const ARGON2_PARALLELISM = 1;
const ARGON2_DERIVED_KEY_BYTES = 128;
const ARGON2_MAX_MEMORY_BYTES = 64 * 1024 * 1024;
const LEGACY_PBKDF2_ITERATIONS = 100000;

export class Encryption {
  private algorithm = 'AES-GCM';
  private keyLength = 256;

  /**
   * Derive encryption keys from passphrase.
   * New identities use Argon2id for local unlock while legacy PBKDF2 records
   * remain readable to avoid stranding existing user data.
   */
  async deriveKeys(passphrase: string, salt: string): Promise<EncryptionKeys> {
    const descriptor = this.parseSaltDescriptor(salt);
    const keys = descriptor.algorithm === 'argon2id'
      ? await argon2idAsync(passphrase, descriptor.rawSalt, {
          t: descriptor.iterations,
          m: descriptor.memoryKiB,
          p: descriptor.parallelism,
          dkLen: ARGON2_DERIVED_KEY_BYTES,
          asyncTick: 10,
          maxmem: ARGON2_MAX_MEMORY_BYTES,
        })
      : await this.deriveLegacyPbkdf2Keys(passphrase, descriptor.legacySaltText);

    return {
      localKey: bytesToBase64(keys.slice(0, 32)),
      cloudKey: bytesToBase64(keys.slice(32, 64)),
      publicKey: bytesToBase64(keys.slice(64, 96)),
      privateKey: bytesToBase64(keys.slice(96, 128))
    };
  }

  /**
   * Encrypt data with AES-256-GCM
   */
  async encrypt(data: any, encryptionKey: string): Promise<string> {
    const encoder = new TextEncoder();
    const dataBuffer = encoder.encode(JSON.stringify(data));
    
    // Generate random IV (12 bytes for GCM)
    const iv = getRandomBytes(12);
    const encrypted = gcm(base64ToBytes(encryptionKey), iv).encrypt(dataBuffer);
    
    // Return format: base64(encrypted):base64(iv)
    return `${bytesToBase64(encrypted)}:${bytesToBase64(iv)}`;
  }

  /**
   * Decrypt data with AES-256-GCM
   */
  async decrypt(encryptedData: string, encryptionKey: string): Promise<any> {
    const [encryptedBase64, ivBase64] = encryptedData.split(':');
    
    if (!encryptedBase64 || !ivBase64) {
      throw new Error('Invalid encrypted data format');
    }
    
    const encrypted = base64ToBytes(encryptedBase64);
    const iv = base64ToBytes(ivBase64);

    try {
      const decrypted = gcm(base64ToBytes(encryptionKey), iv).decrypt(encrypted);
      
      const decoder = new TextDecoder();
      const decryptedText = decoder.decode(decrypted);
      return JSON.parse(decryptedText);
    } catch {
      throw new Error('Decryption failed - wrong key or corrupted data');
    }
  }

  /**
   * Generate a versioned Argon2id salt descriptor for new key records.
   */
  generateSalt(): string {
    const rawSalt = getRandomBytes(32);
    const encodedSalt = bytesToBase64(rawSalt);
    return `${ARGON2_SALT_PREFIX}v=${ARGON2_VERSION}$m=${ARGON2_MEMORY_KIB},t=${ARGON2_ITERATIONS},p=${ARGON2_PARALLELISM}$${encodedSalt}`;
  }

  private async deriveLegacyPbkdf2Keys(passphrase: string, salt: string): Promise<Uint8Array> {
    const encoder = new TextEncoder();
    return pbkdf2Async(sha256, encoder.encode(passphrase), encoder.encode(salt), {
      c: LEGACY_PBKDF2_ITERATIONS,
      dkLen: ARGON2_DERIVED_KEY_BYTES,
    });
  }

  private parseSaltDescriptor(salt: string): SaltDescriptor {
    if (!salt.startsWith(ARGON2_SALT_PREFIX)) {
      return {
        algorithm: 'pbkdf2-sha256',
        encodedSalt: salt,
        legacySaltText: salt,
        iterations: LEGACY_PBKDF2_ITERATIONS,
      };
    }

    const [, versionSegment, costSegment, encodedSalt] = salt.split('$');
    if (!versionSegment || !costSegment || !encodedSalt) {
      throw new Error('Invalid Argon2id salt descriptor');
    }

    const version = Number.parseInt(versionSegment.replace(/^v=/, ''), 10);
    if (!Number.isFinite(version) || version !== ARGON2_VERSION) {
      throw new Error('Unsupported Argon2id salt descriptor version');
    }

    const costParts = new Map<string, number>();
    for (const entry of costSegment.split(',')) {
      const [rawKey, rawValue] = entry.split('=');
      const parsed = Number.parseInt(rawValue ?? '', 10);
      if (!rawKey || !Number.isFinite(parsed) || parsed <= 0) {
        throw new Error('Invalid Argon2id salt descriptor parameters');
      }
      costParts.set(rawKey.trim(), parsed);
    }

    const memoryKiB = costParts.get('m');
    const iterations = costParts.get('t');
    const parallelism = costParts.get('p');
    if (!memoryKiB || !iterations || !parallelism) {
      throw new Error('Incomplete Argon2id salt descriptor parameters');
    }

    return {
      algorithm: 'argon2id',
      encodedSalt,
      rawSalt: base64ToBytes(encodedSalt),
      version,
      memoryKiB,
      iterations,
      parallelism,
    };
  }
}
