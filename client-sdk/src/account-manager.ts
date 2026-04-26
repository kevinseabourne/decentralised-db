/**
 * Account Management SDK
 *
 * Handles multiple accounts on a single device:
 * - List accounts
 * - Switch between accounts
 * - Delete accounts safely
 */

import { Encryption } from './crypto/encryption';
import type { Session, StoredIdentity } from './local/database';

export interface Account {
  id: string;
  publicKey: string;
  displayName?: string;
  createdAt: number;
  lastUpdated: number;
  deviceCount: number;
  storageSizeBytes: number;
  isCurrent: boolean;
}

export interface DeletionRisk {
  level: 'critical' | 'high' | 'medium' | 'low';
  isOnlyDevice: boolean;
  deviceCount: number;
  hasBackups: boolean;
  warningMessage: string;
}

export interface AccountManagerStorage {
  listIdentities(): Promise<StoredIdentity[]>;
  loadIdentity(id: string): Promise<StoredIdentity | null>;
  loadKeys(userId: string): Promise<{
    salt: string;
    encryptedPrivateKey: string;
  } | null>;
  getSession(userId?: string): Promise<Session | null>;
  storeSession(session: Session): Promise<void>;
  clearSession(userId?: string): Promise<void>;
  deleteIdentity(id: string): Promise<void>;
  deleteKeys(userId: string): Promise<void>;
  deleteAccount?(id: string): Promise<void>;
}

export interface AccountManagerOptions {
  estimateStorageSize?: (accountId: string) => Promise<number>;
  onDeleteCurrentAccount?: (accountId: string) => Promise<void>;
  onSwitchAccount?: (accountId: string, passphrase: string) => Promise<void>;
}

export class AccountManager {
  private readonly db: AccountManagerStorage;
  private readonly encryption: Encryption;
  private readonly estimateStorageSizeFn?: (accountId: string) => Promise<number>;
  private readonly onDeleteCurrentAccount?: (accountId: string) => Promise<void>;
  private readonly onSwitchAccount?: (accountId: string, passphrase: string) => Promise<void>;

  constructor(db: AccountManagerStorage, options: AccountManagerOptions = {}) {
    this.db = db;
    this.encryption = new Encryption();
    this.estimateStorageSizeFn = options.estimateStorageSize;
    this.onDeleteCurrentAccount = options.onDeleteCurrentAccount;
    this.onSwitchAccount = options.onSwitchAccount;
  }

  /**
   * List all accounts on this device
   */
  async listAccounts(): Promise<Account[]> {
    const accountRecords = await this.db.listIdentities();
    const accounts: Account[] = [];

    for (const accountData of accountRecords) {
      accounts.push({
        id: accountData.id,
        publicKey: accountData.publicKey,
        displayName: accountData.displayName,
        createdAt: accountData.createdAt,
        lastUpdated: accountData.lastUpdated || accountData.createdAt,
        deviceCount: accountData.devices?.length || 1,
        storageSizeBytes: await this.calculateStorageSize(accountData.id),
        isCurrent: await this.isCurrentAccount(accountData.id),
      });
    }

    return accounts.sort((a, b) => b.lastUpdated - a.lastUpdated);
  }

  /**
   * Get deletion risk for an account
   */
  async getDeletionRisk(accountId: string): Promise<DeletionRisk> {
    const accountData = await this.db.loadIdentity(accountId);
    if (!accountData) {
      throw new Error('Account not found');
    }

    const deviceCount = accountData.devices?.length || 1;
    const isOnlyDevice = deviceCount === 1;
    const hasBackups = deviceCount > 1;

    // Calculate risk level
    let level: DeletionRisk['level'];
    if (isOnlyDevice) {
      level = 'critical';
    } else if (deviceCount === 2) {
      level = 'high';
    } else if (deviceCount <= 3) {
      level = 'medium';
    } else {
      level = 'low';
    }

    // Generate warning message
    const warningMessage = this.generateWarningMessage(level, isOnlyDevice, deviceCount);

    return {
      level,
      isOnlyDevice,
      deviceCount,
      hasBackups,
      warningMessage
    };
  }

  /**
   * Delete an account from this device
   */
  async deleteAccount(accountId: string, options?: {
    deleteFromCloud?: boolean;
    force?: boolean;
  }): Promise<void> {
    const isCurrent = await this.isCurrentAccount(accountId);
    if (isCurrent) {
      await this.onDeleteCurrentAccount?.(accountId);
      await this.db.clearSession(accountId);
    }

    if (typeof this.db.deleteAccount === 'function') {
      await this.db.deleteAccount(accountId);
    } else {
      await this.db.deleteIdentity(accountId);
      await this.db.deleteKeys(accountId);
    }

    if (options?.deleteFromCloud) {
      // Cloud-side identity deletion remains an explicit higher-level action.
    }
  }

  /**
   * Switch to an account using the account passphrase
   */
  async switchToAccount(accountId: string, passphrase?: string): Promise<void> {
    if (!passphrase) {
      throw new Error('Passphrase is required to switch accounts');
    }

    const keys = await this.db.loadKeys(accountId);
    if (!keys) {
      throw new Error('Account keys not found');
    }

    const derivedKeys = await this.encryption.deriveKeys(passphrase, keys.salt);
    await this.encryption.decrypt(keys.encryptedPrivateKey, derivedKeys.localKey);

    if (this.onSwitchAccount) {
      await this.onSwitchAccount(accountId, passphrase);
      return;
    }

    await this.db.storeSession({
      userId: accountId,
      expiresAt: Date.now() + (24 * 3600 * 1000),
    });
  }

  // ========== Helper Methods ==========

  private async calculateStorageSize(accountId: string): Promise<number> {
    if (this.estimateStorageSizeFn) {
      return this.estimateStorageSizeFn(accountId);
    }

    const quota = await navigator.storage?.estimate?.();
    return quota?.usage ?? 0;
  }

  private async isCurrentAccount(accountId: string): Promise<boolean> {
    const session = await this.db.getSession();
    return session?.userId === accountId;
  }

  private generateWarningMessage(
    level: DeletionRisk['level'],
    isOnlyDevice: boolean,
    deviceCount: number
  ): string {
    switch (level) {
      case 'critical':
        return `⚠️ CRITICAL WARNING: This is the ONLY device with this account!\n\n` +
               `If you delete this account:\n` +
               `• All data will be PERMANENTLY LOST\n` +
               `• You CANNOT recover without the 24-word recovery phrase\n\n` +
               `Make sure you have saved your recovery phrase before proceeding!`;

      case 'high':
        return `⚠️ HIGH RISK: Only ${deviceCount} devices have this account.\n\n` +
               `If you delete this account:\n` +
               `• Only 1 backup device remains\n` +
               `• Consider keeping this device as additional backup\n\n` +
               `Ensure you have your 24-word recovery phrase saved.`;

      case 'medium':
        return `⚠️ MEDIUM RISK: ${deviceCount} devices have this account.\n\n` +
               `If you delete this account:\n` +
               `• ${deviceCount - 1} backup devices remain\n` +
               `• Data is relatively safe\n\n` +
               `Confirm you have access to other devices before proceeding.`;

      case 'low':
        return `✅ LOW RISK: ${deviceCount} devices have this account.\n\n` +
               `Safe to delete:\n` +
               `• ${deviceCount - 1} backup devices remain\n` +
               `• Data is well-protected\n\n` +
               `You can restore this account on any device with your passphrase.`;
    }
  }
}

// ========== Helper Functions ==========

/**
 * Format storage size for display
 */
export function formatStorageSize(bytes: number): string {
  if (bytes === 0) return '0 B';
  
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(2))} ${sizes[i]}`;
}

/**
 * Get risk emoji for display
 */
export function getRiskEmoji(level: DeletionRisk['level']): string {
  const emojis = {
    critical: '🔴',
    high: '🟠',
    medium: '🟡',
    low: '🟢'
  };
  return emojis[level];
}
