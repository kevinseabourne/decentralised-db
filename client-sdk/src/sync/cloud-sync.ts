/**
 * CloudSync Module - Invisible cloud synchronization
 * Users never know this exists!
 */

import type { AsyncKeyValueStorage } from '../storage/async-key-value';
import { generateRuntimeUuid } from '../utils/runtime-crypto';

export interface NativeUploadFile {
  uri: string;
  name?: string;
  type?: string;
}

export type UploadableFile = File | Blob | NativeUploadFile;

function isLoopbackHost(hostname: string): boolean {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]' || hostname === '::1';
}

function isNativeUploadFile(value: UploadableFile): value is NativeUploadFile {
  return typeof value === 'object' && value !== null && 'uri' in value && typeof value.uri === 'string';
}

function getUploadFileName(file: UploadableFile): string {
  if ('name' in file && typeof file.name === 'string' && file.name.length > 0) {
    return file.name;
  }

  if (isNativeUploadFile(file)) {
    return file.uri.split('/').pop() ?? 'upload.bin';
  }

  return 'upload.bin';
}

export function buildUploadFormData(file: UploadableFile): FormData {
  const formData = new FormData();

  if (isNativeUploadFile(file)) {
    formData.append('file', {
      uri: file.uri,
      name: getUploadFileName(file),
      type: file.type ?? 'application/octet-stream',
    } as unknown as Blob);
    return formData;
  }

  const filename = getUploadFileName(file);
  if (typeof File !== 'undefined' && file instanceof File) {
    formData.append('file', file, filename);
    return formData;
  }

  if (typeof Blob !== 'undefined' && file instanceof Blob) {
    formData.append('file', file, filename);
    return formData;
  }

  throw new Error('Unsupported upload input. Use a File, Blob, or native { uri, name?, type? } object.');
}

function validateCloudEndpoint(endpoint: string): string {
  const parsed = new URL(endpoint);
  const isSecure = parsed.protocol === 'https:' || (parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname));

  if (!isSecure) {
    throw new Error('CloudSync requires an https:// endpoint or an http:// loopback endpoint');
  }

  return parsed.toString().replace(/\/$/, '');
}

function assertOk(response: Response, operation: string): void {
  if (!response.ok) {
    throw new Error(`${operation} failed with status ${response.status}`);
  }
}

export class CloudSync {
  private endpoint: string;
  private headers: HeadersInit;
  private deviceId?: string;
  private deviceIdStorage?: AsyncKeyValueStorage;
  private deviceIdStorageKey: string;
  private readonly onlineDetector?: () => boolean;

  constructor(endpoint: string, options: CloudSyncOptions = {}) {
    this.endpoint = validateCloudEndpoint(endpoint);
    this.headers = {
      'Content-Type': 'application/json',
    };
    this.deviceId = options.deviceId;
    this.deviceIdStorage = options.deviceIdStorage;
    this.deviceIdStorageKey = options.deviceIdStorageKey ?? 'decentralizeddb_device_id';
    this.onlineDetector = options.isOnline;
  }

  /**
   * Register user in cloud (Web3 - no email/password)
   */
  async register(
    { userId, publicKey, authPublicKey }: RegisterRequest,
    signChallenge: (challenge: string) => Promise<string>,
    existingToken?: string
  ): Promise<CloudResponse> {
    const deviceId = await this.getDeviceId();
    const challenge = await this.requestAuthChallenge({
      action: 'register',
      userId,
      deviceId,
      publicKey,
      authPublicKey,
    }, existingToken);
    const signature = await signChallenge(challenge.challenge);

    const response = await fetch(`${this.endpoint}/api/auth/register`, {
      method: 'POST',
      headers: this.buildHeaders(existingToken),
      body: JSON.stringify({
        userId,
        publicKey,
        authPublicKey,
        challengeId: challenge.challengeId,
        signature,
        deviceId,
      })
    });

    if (!response.ok) {
      throw new Error(`Cloud registration failed with status ${response.status}`);
    }

    const data = await response.json();
    if (data.userId !== userId) {
      throw new Error('Cloud registration returned a different userId than requested');
    }

    return {
      token: data.token,
      sessionId: data.sessionId,
      userId: data.userId,
      offline: false
    };
  }

  /**
   * Login to cloud (Web3 - uses existing session token)
   */
  async login(
    userId: string,
    authPublicKey: string,
    signChallenge: (challenge: string) => Promise<string>
  ): Promise<CloudResponse> {
    const deviceId = await this.getDeviceId();
    const challenge = await this.requestAuthChallenge({
      action: 'verify',
      userId,
      deviceId,
      authPublicKey,
    });
    const signature = await signChallenge(challenge.challenge);

    const response = await fetch(`${this.endpoint}/api/auth/verify`, {
      method: 'POST',
      headers: this.headers,
      body: JSON.stringify({
        userId,
        authPublicKey,
        challengeId: challenge.challengeId,
        signature,
        deviceId,
      })
    });

    if (!response.ok) {
      throw new Error('Cloud login failed');
    }

    const data = await response.json();
    if (data.userId !== userId) {
      throw new Error('Cloud login returned a different userId than requested');
    }

    return data;
  }

  /**
   * Create document in cloud (background sync)
   */
  async create(document: any, token: string): Promise<void> {
    const response = await fetch(`${this.endpoint}/api/crdt`, {
      method: 'POST',
      headers: {
        ...this.headers,
        'Authorization': `Bearer ${token}`
      },
      body: JSON.stringify({
        document_id: document.id,
        collection: document.collection,
        data: document.data,
        vector_clock: document.vector_clock || {},
        encrypted: true
      })
    });
    assertOk(response, 'Cloud document create');
  }

  /**
   * Update document in cloud
   */
  async update(document: any, token: string): Promise<void> {
    const response = await fetch(`${this.endpoint}/api/crdt/${document.id}`, {
      method: 'PUT',
      headers: {
        ...this.headers,
        'Authorization': `Bearer ${token}`
      },
      body: JSON.stringify({
        collection: document.collection,
        data: document.data,
        vector_clock: document.vector_clock || {},
        encrypted: true
      })
    });
    assertOk(response, 'Cloud document update');
  }

  /**
   * Delete document from cloud
   */
  async delete({ collection, id }: any, token: string): Promise<void> {
    const search = new URLSearchParams({ collection });
    const response = await fetch(`${this.endpoint}/api/crdt/${id}?${search.toString()}`, {
      method: 'DELETE',
      headers: {
        ...this.headers,
        'Authorization': `Bearer ${token}`
      }
    });
    assertOk(response, 'Cloud document delete');
  }

  /**
   * Find documents in cloud
   */
  async find(collection: string, query: any, token: string): Promise<any[]> {
    // For now, return empty array if offline
    // In production, this would query the cloud
    if (!this.isOnline()) {
      return [];
    }

    try {
      const search = new URLSearchParams();
      if (query && Object.keys(query).length > 0) {
        search.set('query', JSON.stringify(query));
      }

      const response = await fetch(`${this.endpoint}/api/crdt/${collection}${search.toString() ? `?${search.toString()}` : ''}`, {
        method: 'GET',
        headers: {
          ...this.headers,
          'Authorization': `Bearer ${token}`
        }
      });

      if (!response.ok) {
        return [];
      }

      const data = await response.json();
      return Array.isArray(data) ? data : [data];
    } catch {
      return [];
    }
  }

  /**
   * Get all user data from cloud (for initial sync)
   */
  async getAllUserData(userId: string, token: string): Promise<any> {
    const response = await fetch(`${this.endpoint}/api/crdt/user/${encodeURIComponent(userId)}`, {
      method: 'GET',
      headers: {
        ...this.headers,
        'Authorization': `Bearer ${token}`
      }
    });

    if (!response.ok) {
      throw new Error(`Cloud sync bootstrap failed with status ${response.status}`);
    }

    return await response.json();
  }

  /**
   * Upload file to R2 storage
   */
  async uploadFile(file: UploadableFile, token: string): Promise<string> {
    const formData = buildUploadFormData(file);

    const response = await fetch(`${this.endpoint}/api/media/upload`, {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${token}`
      },
      body: formData
    });

    if (!response.ok) {
      throw new Error('File upload failed');
    }

    const data = await response.json();
    return data.url;
  }

  /**
   * Get device ID (for multi-device sync)
   */
  private async getDeviceId(): Promise<string> {
    if (this.deviceId) {
      return this.deviceId;
    }

    if (this.deviceIdStorage) {
      const existing = await this.deviceIdStorage.getItem(this.deviceIdStorageKey);
      if (existing) {
        this.deviceId = existing;
        return existing;
      }
    }

    const generated = `device_${generateRuntimeUuid()}`;
    this.deviceId = generated;

    if (this.deviceIdStorage) {
      await this.deviceIdStorage.setItem(this.deviceIdStorageKey, generated);
    }

    return generated;
  }

  private async requestAuthChallenge(request: AuthChallengeRequest, existingToken?: string): Promise<AuthChallengeResponse> {
    const response = await fetch(`${this.endpoint}/api/auth/challenge`, {
      method: 'POST',
      headers: this.buildHeaders(existingToken),
      body: JSON.stringify(request),
    });

    if (!response.ok) {
      throw new Error(`Cloud auth challenge failed with status ${response.status}`);
    }

    return await response.json();
  }

  private buildHeaders(existingToken?: string): HeadersInit {
    if (!existingToken) {
      return this.headers;
    }

    return {
      ...this.headers,
      'Authorization': `Bearer ${existingToken}`,
    };
  }

  private isOnline(): boolean {
    if (this.onlineDetector) {
      return this.onlineDetector();
    }

    return typeof navigator === 'undefined' ? true : navigator.onLine;
  }
}

// Type definitions
interface RegisterRequest {
  userId: string;
  publicKey: string;
  authPublicKey: string;
}

interface CloudResponse {
  token: string;
  sessionId: string;
  userId: string;
  offline?: boolean;
}

interface AuthChallengeRequest {
  action: 'register' | 'verify';
  userId: string;
  deviceId: string;
  publicKey?: string;
  authPublicKey: string;
}

interface AuthChallengeResponse {
  challengeId: string;
  challenge: string;
  expiresAt: number;
}

export interface CloudSyncOptions {
  deviceId?: string;
  deviceIdStorage?: AsyncKeyValueStorage;
  deviceIdStorageKey?: string;
  isOnline?: () => boolean;
}
