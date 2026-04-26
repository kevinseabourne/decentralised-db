/**
 * Cloud Authentication SDK
 * 
 * TypeScript/JavaScript bindings for:
 * - Data Classification (Phase 1)
 * - MFA with Recovery (Phase 4)
 * - Privacy Mode Migration (Phase 5)
 * - Device Revocation (Phase 7)
 */

// ============================================================================
// Phase 1: Data Classification Types
// ============================================================================

export enum PrivacyTier {
  Private = 'private',
  Hybrid = 'hybrid',
  Public = 'public',
}

export enum PrivacyMode {
  Cloud = 'cloud',
  Hybrid = 'hybrid',
  PrivacyFirst = 'privacy-first',
}

export interface DataClassification {
  privacyTier: PrivacyTier;
  reason?: string;
  retentionDays?: number;
  deletable: boolean;
}

export interface StorageStrategy {
  cloudStorage: boolean;
  localOnly: boolean;
  encryptionRequired: boolean;
  p2pSync: boolean;
}

// ============================================================================
// Phase 4: MFA Types
// ============================================================================

export enum TwoFactorMethod {
  TOTP = 'totp',
  BackupCode = 'backup-code',
  RecoveryPhrase = 'recovery-phrase',
}

export interface TwoFactorSetup {
  method: TwoFactorMethod;
  secret?: string;
  qrCodeUrl?: string;
  backupCodes?: string[];
  enabled: boolean;
}

export interface MFAVerification {
  method: TwoFactorMethod;
  code: string;
}

// ============================================================================
// Phase 5: Migration Types
// ============================================================================

export enum MigrationPhase {
  Preparing = 'preparing',
  BackingUp = 'backing-up',
  Migrating = 'migrating',
  Verifying = 'verifying',
  Finalizing = 'finalizing',
  Completed = 'completed',
}

export interface MigrationProgress {
  phase: MigrationPhase;
  currentDocument: number;
  totalDocuments: number;
  percentComplete: number;
  estimatedTimeRemaining?: number;
}

export interface MigrationOptions {
  deleteCloudAuth: boolean;
  migratePrivateData: boolean;
  migrateHybridData: boolean;
  keepLocalBackup: boolean;
}

export interface MigrationReport {
  startedAt: Date;
  completedAt?: Date;
  migratedDocuments: number;
  failedDocuments: number;
  deletedFromCloud: number;
  errors: string[];
}

// ============================================================================
// Phase 7: Device Revocation Types
// ============================================================================

export enum RevocationReason {
  DeviceLost = 'device-lost',
  DeviceCompromised = 'device-compromised',
  UserRevoked = 'user-revoked',
  Inactive = 'inactive',
  Other = 'other',
}

export interface RevocationEvent {
  identityId: string;
  deviceId: string;
  revokedAt: Date;
  reason: RevocationReason;
  vaultReencrypted: boolean;
}

export interface PassphraseChangeEvent {
  identityId: string;
  changedAt: Date;
  devicesUpdated: number;
  twoFactorVerified: boolean;
}

export interface DeviceInfo {
  deviceId: string;
  name: string;
  publicKey: string;
  addedAt: Date;
  lastSeen: Date;
  capabilities: string[];
  trustLevel: number;
  isRevoked: boolean;
}

const DEFAULT_MIGRATION_PROGRESS_POLL_MS = 2_000;

function isLoopbackHost(hostname: string): boolean {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]' || hostname === '::1';
}

function validateCloudAuthEndpoint(baseUrl: string): string {
  const parsed = new URL(baseUrl);
  const isSecure = parsed.protocol === 'https:' || (parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname));

  if (!isSecure) {
    throw new Error('CloudAuthClient requires an https:// endpoint or an http:// loopback endpoint');
  }

  return parsed.toString().replace(/\/$/, '');
}

// ============================================================================
// Main Cloud Auth Client
// ============================================================================

export class CloudAuthClient {
  private baseUrl: string;
  private identityId?: string;
  private authToken?: string;
  private abortControllers: Map<string, AbortController> = new Map();

  constructor(baseUrl: string, authToken?: string) {
    this.baseUrl = validateCloudAuthEndpoint(baseUrl);
    this.authToken = authToken;
  }

  /**
   * Set authentication token
   */
  setAuthToken(token: string): void {
    this.authToken = token;
  }

  /**
   * Get default fetch headers
   */
  private getHeaders(): HeadersInit {
    const headers: HeadersInit = {
      'Content-Type': 'application/json',
    };
    if (this.authToken) {
      headers['Authorization'] = `Bearer ${this.authToken}`;
    }
    return headers;
  }

  // ========================================================================
  // Phase 1: Data Classification
  // ========================================================================

  /**
   * Create a document with data classification
   */
  async createDocument(
    collection: string,
    data: any,
    classification: DataClassification
  ): Promise<{ id: string; classification: DataClassification }> {
    const response = await fetch(`${this.baseUrl}/documents`, {
      method: 'POST',
      headers: this.getHeaders(),
      body: JSON.stringify({
        collection,
        data,
        classification,
      }),
    });

    if (!response.ok) {
      throw new Error(`Failed to create document: ${response.statusText}`);
    }

    return response.json();
  }

  /**
   * Get recommended storage strategy for a classification
   */
  getStorageStrategy(classification: DataClassification): StorageStrategy {
    switch (classification.privacyTier) {
      case PrivacyTier.Private:
        return {
          cloudStorage: false,
          localOnly: true,
          encryptionRequired: true,
          p2pSync: true,
        };
      case PrivacyTier.Hybrid:
        return {
          cloudStorage: true,
          localOnly: false,
          encryptionRequired: true,
          p2pSync: true,
        };
      case PrivacyTier.Public:
        return {
          cloudStorage: true,
          localOnly: false,
          encryptionRequired: false,
          p2pSync: true,
        };
    }
  }

  // Phase 4: MFA
  // ========================================================================

  /**
   * Enable two-factor authentication
   */
  async enableMFA(method: TwoFactorMethod): Promise<TwoFactorSetup> {
    const response = await fetch(`${this.baseUrl}/auth/mfa/enable`, {
      method: 'POST',
      headers: this.getHeaders(),
      body: JSON.stringify({ method }),
    });

    if (!response.ok) {
      throw new Error('Failed to enable MFA');
    }

    return response.json();
  }

  /**
   * Verify MFA code
   */
  async verifyMFA(verification: MFAVerification): Promise<boolean> {
    const response = await fetch(`${this.baseUrl}/auth/mfa/verify`, {
      method: 'POST',
      headers: this.getHeaders(),
      body: JSON.stringify(verification),
    });

    if (!response.ok) {
      return false;
    }

    const { valid } = await response.json();
    return valid;
  }

  /**
   * Bypass MFA with recovery phrase
   */
  async verifyWithRecoveryPhrase(recoveryPhrase: string): Promise<boolean> {
    const response = await fetch(`${this.baseUrl}/auth/mfa/verify-recovery`, {
      method: 'POST',
      headers: this.getHeaders(),
      body: JSON.stringify({ recoveryPhrase }),
    });

    if (!response.ok) {
      return false;
    }

    const { valid } = await response.json();
    return valid;
  }

  // ========================================================================
  // Phase 5: Privacy Mode Migration
  // ========================================================================

  /**
   * Start privacy mode migration
   */
  async startMigration(
    fromMode: PrivacyMode,
    toMode: PrivacyMode,
    options: MigrationOptions
  ): Promise<{ migrationId: string }> {
    const response = await fetch(`${this.baseUrl}/migration/start`, {
      method: 'POST',
      headers: this.getHeaders(),
      body: JSON.stringify({
        fromMode,
        toMode,
        options,
      }),
    });

    if (!response.ok) {
      throw new Error('Failed to start migration');
    }

    return response.json();
  }

  /**
   * Get migration progress
   */
  async getMigrationProgress(migrationId: string): Promise<MigrationProgress> {
    const response = await fetch(`${this.baseUrl}/migration/${migrationId}/progress`, {
      headers: this.getHeaders(),
    });

    if (!response.ok) {
      throw new Error('Failed to get migration progress');
    }

    return response.json();
  }

  /**
   * Get migration report
   */
  async getMigrationReport(migrationId: string): Promise<MigrationReport> {
    const response = await fetch(`${this.baseUrl}/migration/${migrationId}/report`, {
      headers: this.getHeaders(),
    });

    if (!response.ok) {
      throw new Error('Failed to get migration report');
    }

    return response.json();
  }

  /**
   * Subscribe to migration progress updates
   */
  subscribeToMigration(
    migrationId: string,
    onProgress: (progress: MigrationProgress) => void,
    onError?: (error: Error) => void
  ): () => void {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let pollInFlight = false;

    const scheduleNextPoll = (delay: number): void => {
      if (cancelled) {
        return;
      }

      timer = setTimeout(() => {
        void pollProgress();
      }, delay);
    };

    const pollProgress = async (): Promise<void> => {
      if (cancelled || pollInFlight) {
        return;
      }

      pollInFlight = true;
      try {
        const progress = await this.getMigrationProgress(migrationId);
        if (cancelled) {
          return;
        }

        onProgress(progress);

        if (progress.phase === MigrationPhase.Completed) {
          cancelled = true;
          return;
        }
      } catch (error) {
        if (!cancelled) {
          onError?.(error instanceof Error ? error : new Error(String(error)));
        }
      } finally {
        pollInFlight = false;
        if (!cancelled) {
          scheduleNextPoll(DEFAULT_MIGRATION_PROGRESS_POLL_MS);
        }
      }
    };

    void pollProgress();

    return () => {
      cancelled = true;
      if (timer) {
        clearTimeout(timer);
      }
    };
  }

  // ========================================================================
  // Phase 7: Device Revocation & Passphrase Rotation
  // ========================================================================

  /**
   * Revoke a device
   */
  async revokeDevice(
    deviceId: string,
    passphrase: string,
    reason: RevocationReason,
    reencryptVault: boolean = true
  ): Promise<RevocationEvent> {
    const response = await fetch(`${this.baseUrl}/auth/devices/${deviceId}/revoke`, {
      method: 'POST',
      headers: this.getHeaders(),
      body: JSON.stringify({
        passphrase,
        reason,
        reencryptVault,
      }),
    });

    if (!response.ok) {
      throw new Error('Failed to revoke device');
    }

    return response.json();
  }

  /**
   * Change passphrase
   */
  async changePassphrase(
    oldPassphrase: string,
    newPassphrase: string,
    twoFactorCode?: string
  ): Promise<PassphraseChangeEvent> {
    // Client-side validation
    const validation = validatePassphraseStrength(newPassphrase);
    if (!validation.valid) {
      throw new Error(`Weak passphrase: ${validation.errors.join(', ')}`);
    }

    if (oldPassphrase === newPassphrase) {
      throw new Error('New passphrase must be different from old passphrase');
    }

    const response = await fetch(`${this.baseUrl}/auth/passphrase/change`, {
      method: 'POST',
      headers: this.getHeaders(),
      body: JSON.stringify({
        oldPassphrase,
        newPassphrase,
        twoFactorCode,
      }),
    });

    if (!response.ok) {
      let errorMessage = 'Failed to change passphrase';
      try {
        const error = await response.json();
        errorMessage = error.message || errorMessage;
      } catch {
        // Response is not JSON, use status text
        errorMessage = response.statusText || errorMessage;
      }
      throw new Error(errorMessage);
    }

    return response.json();
  }

  /**
   * Rotate device keys
   */
  async rotateDeviceKeys(deviceId: string, passphrase: string): Promise<void> {
    const response = await fetch(`${this.baseUrl}/auth/devices/${deviceId}/rotate-keys`, {
      method: 'POST',
      headers: this.getHeaders(),
      body: JSON.stringify({ passphrase }),
    });

    if (!response.ok) {
      throw new Error('Failed to rotate device keys');
    }
  }

  /**
   * List all devices
   */
  async listDevices(): Promise<DeviceInfo[]> {
    const response = await fetch(`${this.baseUrl}/auth/devices`, {
      headers: this.getHeaders(),
    });

    if (!response.ok) {
      throw new Error('Failed to list devices');
    }

    return response.json();
  }

  /**
   * List revoked devices
   */
  async listRevokedDevices(): Promise<DeviceInfo[]> {
    const response = await fetch(`${this.baseUrl}/auth/devices/revoked`, {
      headers: this.getHeaders(),
    });

    if (!response.ok) {
      throw new Error('Failed to list revoked devices');
    }

    return response.json();
  }

  /**
   * Cleanup revoked devices
   */
  async cleanupRevokedDevices(passphrase: string): Promise<{ removed: number }> {
    const response = await fetch(`${this.baseUrl}/auth/devices/cleanup`, {
      method: 'POST',
      headers: this.getHeaders(),
      body: JSON.stringify({ passphrase }),
    });

    if (!response.ok) {
      throw new Error('Failed to cleanup revoked devices');
    }

    return response.json();
  }
}

// ============================================================================
// Helper Functions
// ============================================================================

/**
 * Validate passphrase strength (client-side)
 */
export function validatePassphraseStrength(passphrase: string): {
  valid: boolean;
  errors: string[];
} {
  const errors: string[] = [];

  if (passphrase.length < 12) {
    errors.push('Passphrase must be at least 12 characters');
  }

  const hasUppercase = /[A-Z]/.test(passphrase);
  const hasLowercase = /[a-z]/.test(passphrase);
  const hasDigit = /\d/.test(passphrase);
  const hasSpecial = /[^A-Za-z0-9]/.test(passphrase);

  const complexity = [hasUppercase, hasLowercase, hasDigit, hasSpecial].filter(Boolean).length;

  if (complexity < 3) {
    errors.push(
      'Passphrase must contain at least 3 of: uppercase, lowercase, digit, special character'
    );
  }

  return {
    valid: errors.length === 0,
    errors,
  };
}

/**
 * Format recovery phrase for display
 */
export function formatRecoveryPhrase(phrase: string): string[] {
  return phrase.split(' ').map((word, i) => `${i + 1}. ${word}`);
}

/**
 * Get privacy tier recommendation based on data sensitivity
 */
export function recommendPrivacyTier(dataType: string): PrivacyTier {
  const sensitiveTypes = [
    'password',
    'credit-card',
    'ssn',
    'private-key',
    'medical',
    'financial',
  ];

  const publicTypes = ['blog-post', 'public-profile', 'public-comment'];

  const lowerType = dataType.toLowerCase();

  if (sensitiveTypes.some((type) => lowerType.includes(type))) {
    return PrivacyTier.Private;
  }

  if (publicTypes.some((type) => lowerType.includes(type))) {
    return PrivacyTier.Public;
  }

  return PrivacyTier.Hybrid;
}

// Default export for convenience
export default CloudAuthClient;
