/**
 * Multi-CDN Media Service
 * Stores media to multiple CDNs (Cloudflare R2 + BunnyCDN)
 * Can optionally race CDNs for fastest load (when budget allows)
 */

export interface CDNConfig {
  cloudflare: {
    enabled: boolean;
    bucket: any; // R2 bucket
    publicUrl: string;
    customDomain?: string;
  };
  bunny: {
    enabled: boolean;
    apiKey: string;
    storageZone: string;
    pullZone: string;
    storageUrl: string; // e.g., https://storage.bunnycdn.com
    cdnUrl: string; // e.g., https://yourzone.b-cdn.net
  };
  encryption?: {
    key?: string;
    keyId?: string;
    allowUnencryptedUploads?: boolean;
  };
  raceMode?: boolean; // Enable racing for fastest CDN (costs more)
  fallbackMode?: 'cloudflare' | 'bunny' | 'both'; // Which to use when race is disabled
}

export interface MediaEncryptionMetadata {
  encrypted: true;
  algorithm: string;
  keyId: string;
  iv: string;
  originalContentType?: string;
  authTag?: string;
}

export interface MediaUploadResult {
  id: string;
  cloudflareUrl?: string;
  bunnyUrl?: string;
  primaryUrl: string; // The URL to use by default
  size: number;
  storedSize: number;
  contentType: string;
  uploadedAt: number;
  encryption: MediaEncryptionMetadata | null;
  cdnStatus: {
    cloudflare?: 'success' | 'failed' | 'disabled';
    bunny?: 'success' | 'failed' | 'disabled';
  };
}

export interface MediaLoadResult {
  url: string;
  cdn: 'cloudflare' | 'bunny';
  loadTime?: number;
  fromCache?: boolean;
}

export interface MediaUploadOptions {
  contentType?: string;
  metadata?: Record<string, string>;
  alreadyEncrypted?: boolean;
  encryptionMetadata?: Partial<MediaEncryptionMetadata>;
  allowUnencryptedUpload?: boolean;
}

interface PreparedMediaUpload {
  body: ArrayBuffer;
  contentType: string;
  metadata: Record<string, string>;
  encryption: MediaEncryptionMetadata | null;
}

function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }

  let binary = '';
  for (let index = 0; index < bytes.length; index += 0x8000) {
    binary += String.fromCharCode(...bytes.slice(index, index + 0x8000));
  }
  return btoa(binary);
}

function copyArrayBuffer(value: ArrayBuffer): ArrayBuffer {
  const bytes = new Uint8Array(value);
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function getWebCrypto(): Crypto {
  if (!globalThis.crypto?.subtle || !globalThis.crypto?.getRandomValues) {
    throw new Error('Encrypted media uploads require Web Crypto AES-GCM support');
  }
  return globalThis.crypto;
}

/**
 * Multi-CDN Media Service - Handles media across multiple CDNs
 */
export class MultiCDNMediaService {
  private config: CDNConfig;
  private performanceCache: Map<string, { cloudflare?: number; bunny?: number }> = new Map();
  private uploadEncryptionKey?: Promise<CryptoKey>;

  constructor(config: CDNConfig) {
    this.config = config;
    console.log('🌐 Multi-CDN initialized:', {
      cloudflare: config.cloudflare.enabled,
      bunny: config.bunny.enabled,
      raceMode: config.raceMode || false
    });
  }

  private async normalizeMediaInput(file: ArrayBuffer | Blob | File): Promise<ArrayBuffer> {
    if (file instanceof ArrayBuffer) {
      return copyArrayBuffer(file);
    }

    if (typeof Blob !== 'undefined' && file instanceof Blob) {
      return await file.arrayBuffer();
    }

    throw new Error('Unsupported media upload input');
  }

  private async getUploadEncryptionKey(): Promise<CryptoKey> {
    if (!this.uploadEncryptionKey) {
      const rawKey = this.config.encryption?.key;
      if (typeof rawKey !== 'string' || rawKey.trim().length < 32) {
        throw new Error('MultiCDNMediaService requires CDN encryption key with at least 32 characters before upload');
      }

      const crypto = getWebCrypto();
      this.uploadEncryptionKey = crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(rawKey),
      ).then((digest) => crypto.subtle.importKey(
        'raw',
        digest,
        { name: 'AES-GCM' },
        false,
        ['encrypt'],
      ));
    }

    return this.uploadEncryptionKey;
  }

  private getEncryptionKeyId(): string {
    return this.config.encryption?.keyId || 'multi-cdn-media:v1';
  }

  private async encryptUploadPayload(
    rawBody: ArrayBuffer,
    key: string,
    options?: MediaUploadOptions,
  ): Promise<PreparedMediaUpload> {
    const crypto = getWebCrypto();
    const iv = new Uint8Array(12);
    crypto.getRandomValues(iv);

    const keyId = this.getEncryptionKeyId();
    const aad = new TextEncoder().encode(`decentralised-db:media:${keyId}:${key}`);
    const encrypted = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      await this.getUploadEncryptionKey(),
      rawBody,
    );
    const originalContentType = options?.contentType || 'application/octet-stream';
    const encryption: MediaEncryptionMetadata = {
      encrypted: true,
      algorithm: 'AES-GCM',
      keyId,
      iv: bytesToBase64(iv),
      originalContentType,
    };

    return {
      body: encrypted,
      contentType: 'application/octet-stream',
      metadata: {
        ...(options?.metadata || {}),
        encrypted: 'true',
        algorithm: encryption.algorithm,
        keyId: encryption.keyId,
        iv: encryption.iv,
        originalContentType,
      },
      encryption,
    };
  }

  private prepareAlreadyEncryptedPayload(
    rawBody: ArrayBuffer,
    options?: MediaUploadOptions,
  ): PreparedMediaUpload {
    const keyId = options?.encryptionMetadata?.keyId;
    const iv = options?.encryptionMetadata?.iv;
    const algorithm = options?.encryptionMetadata?.algorithm;
    if (!keyId || !iv || !algorithm) {
      throw new Error('alreadyEncrypted media uploads must include algorithm, keyId, and iv metadata');
    }

    const metadata: Record<string, string> = {
      ...(options?.metadata || {}),
      encrypted: 'true',
      algorithm,
      keyId,
      iv,
    };
    if (options.encryptionMetadata?.authTag) {
      metadata.authTag = options.encryptionMetadata.authTag;
    }
    if (options.encryptionMetadata?.originalContentType || options.contentType) {
      metadata.originalContentType = options.encryptionMetadata?.originalContentType || options.contentType || 'application/octet-stream';
    }

    return {
      body: rawBody,
      contentType: options?.contentType || 'application/octet-stream',
      metadata,
      encryption: {
        encrypted: true,
        algorithm,
        keyId,
        iv,
        originalContentType: metadata.originalContentType,
        authTag: metadata.authTag,
      },
    };
  }

  private async prepareUploadPayload(
    rawBody: ArrayBuffer,
    key: string,
    options?: MediaUploadOptions,
  ): Promise<PreparedMediaUpload> {
    if (options?.alreadyEncrypted) {
      return this.prepareAlreadyEncryptedPayload(rawBody, options);
    }

    if (this.config.encryption?.allowUnencryptedUploads || options?.allowUnencryptedUpload) {
      return {
        body: rawBody,
        contentType: options?.contentType || 'application/octet-stream',
        metadata: options?.metadata || {},
        encryption: null,
      };
    }

    return this.encryptUploadPayload(rawBody, key, options);
  }

  /**
   * Upload media to all enabled CDNs
   */
  async uploadMedia(
    file: ArrayBuffer | Blob | File,
    key: string,
    options?: MediaUploadOptions
  ): Promise<MediaUploadResult> {
    const startTime = Date.now();
    const rawFileBuffer = await this.normalizeMediaInput(file);
    const prepared = await this.prepareUploadPayload(rawFileBuffer, key, options);
    const size = rawFileBuffer.byteLength;
    
    console.log(`📤 Uploading ${key} to multiple CDNs...`);

    const uploadOptions = {
      contentType: prepared.contentType,
      metadata: prepared.metadata,
    };

    // Prepare upload promises
    const uploads: Promise<any>[] = [];
    const result: MediaUploadResult = {
      id: key,
      size,
      storedSize: prepared.body.byteLength,
      contentType: prepared.contentType,
      uploadedAt: Date.now(),
      primaryUrl: '', // Will be set based on config
      encryption: prepared.encryption,
      cdnStatus: {}
    };

    // Upload to Cloudflare R2 if enabled
    if (this.config.cloudflare.enabled) {
      uploads.push(
        this.uploadToCloudflare(prepared.body, key, uploadOptions)
          .then(url => {
            result.cloudflareUrl = url;
            result.cdnStatus.cloudflare = 'success';
            return { cdn: 'cloudflare', url };
          })
          .catch(error => {
            console.error('❌ Cloudflare upload failed:', error);
            result.cdnStatus.cloudflare = 'failed';
            return null;
          })
      );
    } else {
      result.cdnStatus.cloudflare = 'disabled';
    }

    // Upload to BunnyCDN if enabled
    if (this.config.bunny.enabled) {
      uploads.push(
        this.uploadToBunny(prepared.body, key, uploadOptions)
          .then(url => {
            result.bunnyUrl = url;
            result.cdnStatus.bunny = 'success';
            return { cdn: 'bunny', url };
          })
          .catch(error => {
            console.error('❌ BunnyCDN upload failed:', error);
            result.cdnStatus.bunny = 'failed';
            return null;
          })
      );
    } else {
      result.cdnStatus.bunny = 'disabled';
    }

    // Wait for all uploads
    await Promise.allSettled(uploads);
    
    // Determine primary URL based on config and results
    result.primaryUrl = this.determinePrimaryUrl(result);
    if (!result.primaryUrl) {
      throw new Error('Media upload failed on all enabled CDNs');
    }

    const uploadTime = Date.now() - startTime;
    console.log(`✅ Upload complete in ${uploadTime}ms`, result.cdnStatus);

    return result;
  }

  /**
   * Upload to Cloudflare R2
   */
  private async uploadToCloudflare(
    file: ArrayBuffer | Blob,
    key: string,
    options?: any
  ): Promise<string> {
    const { bucket, customDomain, publicUrl } = this.config.cloudflare;
    
    // Upload to R2
    await bucket.put(key, file, {
      httpMetadata: {
        contentType: options?.contentType,
        cacheControl: 'public, max-age=31536000', // 1 year cache
      },
      customMetadata: options?.metadata
    });

    // Return the public URL
    const baseUrl = customDomain || publicUrl;
    return `${baseUrl}/${key}`;
  }

  /**
   * Upload to BunnyCDN
   */
  private async uploadToBunny(
    file: ArrayBuffer | Blob,
    key: string,
    options?: any
  ): Promise<string> {
    const { apiKey, storageZone, storageUrl, cdnUrl } = this.config.bunny;
    
    // Convert to buffer if needed
    const buffer = file instanceof ArrayBuffer 
      ? file 
      : await (file as Blob).arrayBuffer();

    // Upload to Bunny Storage
    const response = await fetch(
      `${storageUrl}/${storageZone}/${key}`,
      {
        method: 'PUT',
        headers: {
          'AccessKey': apiKey,
          'Content-Type': options?.contentType || 'application/octet-stream',
        },
        body: buffer
      }
    );

    if (!response.ok) {
      throw new Error(`BunnyCDN upload failed: ${response.status}`);
    }

    // Return the CDN URL
    return `${cdnUrl}/${key}`;
  }

  /**
   * Get media URL - can race CDNs or use fallback
   */
  async getMediaUrl(
    key: string,
    urls: {
      cloudflareUrl?: string;
      bunnyUrl?: string;
    }
  ): Promise<MediaLoadResult> {
    const sanitizedUrls = {
      cloudflareUrl: this.sanitizeProviderUrl(urls.cloudflareUrl, 'cloudflare'),
      bunnyUrl: this.sanitizeProviderUrl(urls.bunnyUrl, 'bunny'),
    };

    // If race mode is disabled or we only have one URL, use fallback logic
    if (!this.config.raceMode || (!sanitizedUrls.cloudflareUrl || !sanitizedUrls.bunnyUrl)) {
      return this.getFallbackUrl(sanitizedUrls);
    }

    // Race mode: Test both CDNs and use the fastest
    return this.raceCDNs(key, sanitizedUrls);
  }

  /**
   * Race CDNs to find the fastest
   */
  private async raceCDNs(
    key: string,
    urls: {
      cloudflareUrl?: string;
      bunnyUrl?: string;
    }
  ): Promise<MediaLoadResult> {
    console.log(`🏁 Racing CDNs for ${key}...`);

    // Check performance cache first
    const cached = this.performanceCache.get(key);
    if (cached) {
      // Use cached performance data to pick fastest
      if (cached.cloudflare && cached.bunny) {
        const fastest = cached.cloudflare < cached.bunny ? 'cloudflare' : 'bunny';
        console.log(`📊 Using cached winner: ${fastest}`);
        return {
          url: fastest === 'cloudflare' ? urls.cloudflareUrl! : urls.bunnyUrl!,
          cdn: fastest,
          fromCache: true
        };
      }
    }

    // Race both CDNs with HEAD requests
    const races: Promise<{ cdn: 'cloudflare' | 'bunny'; time: number; url: string }>[] = [];

    if (urls.cloudflareUrl) {
      races.push(
        this.testCDNSpeed(urls.cloudflareUrl, 'cloudflare')
      );
    }

    if (urls.bunnyUrl) {
      races.push(
        this.testCDNSpeed(urls.bunnyUrl, 'bunny')
      );
    }

    try {
      // First CDN to respond wins
      const winner = await Promise.race(races);
      
      console.log(`🏆 ${winner.cdn} won the race (${winner.time}ms)`);
      
      // Cache the performance result
      if (!this.performanceCache.has(key)) {
        this.performanceCache.set(key, {});
      }
      this.performanceCache.get(key)![winner.cdn] = winner.time;

      // Clean up cache if it gets too large
      if (this.performanceCache.size > 1000) {
        const firstKey = this.performanceCache.keys().next().value;
        this.performanceCache.delete(firstKey);
      }

      return {
        url: winner.url,
        cdn: winner.cdn,
        loadTime: winner.time
      };
    } catch (error) {
      console.error('❌ CDN race failed, using fallback:', error);
      return this.getFallbackUrl(urls);
    }
  }

  /**
   * Test CDN speed with a HEAD request
   */
  private async testCDNSpeed(
    url: string,
    cdn: 'cloudflare' | 'bunny'
  ): Promise<{ cdn: 'cloudflare' | 'bunny'; time: number; url: string }> {
    const startTime = performance.now();
    
    try {
      await fetch(url, {
        method: 'HEAD',
        mode: 'no-cors', // Avoid CORS issues
        cache: 'no-cache' // Force fresh request
      });
      
      const endTime = performance.now();
      const loadTime = endTime - startTime;
      
      return { cdn, time: loadTime, url };
    } catch (error) {
      // If HEAD fails, try GET with Range header (some CDNs don't support HEAD)
      await fetch(url, {
        method: 'GET',
        headers: { 'Range': 'bytes=0-0' }, // Request only 1 byte
        mode: 'no-cors',
        cache: 'no-cache'
      });
      
      const endTime = performance.now();
      const loadTime = endTime - startTime;
      
      return { cdn, time: loadTime, url };
    }
  }

  /**
   * Get fallback URL when not racing
   */
  private getFallbackUrl(
    urls: {
      cloudflareUrl?: string;
      bunnyUrl?: string;
    }
  ): MediaLoadResult {
    const fallback = this.config.fallbackMode || 'cloudflare';
    
    // Try primary fallback first
    if (fallback === 'cloudflare' && urls.cloudflareUrl) {
      return {
        url: urls.cloudflareUrl,
        cdn: 'cloudflare'
      };
    }
    
    if (fallback === 'bunny' && urls.bunnyUrl) {
      return {
        url: urls.bunnyUrl,
        cdn: 'bunny'
      };
    }

    // If primary fallback not available, use the other
    if (urls.cloudflareUrl) {
      return {
        url: urls.cloudflareUrl,
        cdn: 'cloudflare'
      };
    }
    
    if (urls.bunnyUrl) {
      return {
        url: urls.bunnyUrl,
        cdn: 'bunny'
      };
    }

    throw new Error('No CDN URLs available');
  }

  private sanitizeProviderUrl(
    rawUrl: string | undefined,
    provider: 'cloudflare' | 'bunny'
  ): string | undefined {
    if (typeof rawUrl !== 'string' || rawUrl.trim() === '') {
      return undefined;
    }

    try {
      const parsed = new URL(rawUrl);
      if (parsed.protocol !== 'https:') {
        return undefined;
      }

      const configuredUrls = provider === 'cloudflare'
        ? [this.config.cloudflare.customDomain, this.config.cloudflare.publicUrl]
        : [this.config.bunny.cdnUrl];

      const allowedHosts = configuredUrls
        .filter((value): value is string => typeof value === 'string' && value.trim().length > 0)
        .map((value) => new URL(value).hostname);

      return allowedHosts.includes(parsed.hostname) ? parsed.toString() : undefined;
    } catch {
      return undefined;
    }
  }

  /**
   * Determine primary URL based on config and upload results
   */
  private determinePrimaryUrl(result: MediaUploadResult): string {
    const fallback = this.config.fallbackMode || 'cloudflare';
    
    // If race mode is enabled and both URLs exist, we'll determine at load time
    if (this.config.raceMode && result.cloudflareUrl && result.bunnyUrl) {
      // Return primary fallback for now
      return fallback === 'bunny' && result.bunnyUrl 
        ? result.bunnyUrl 
        : result.cloudflareUrl || result.bunnyUrl || '';
    }

    // Use fallback mode
    if (fallback === 'bunny' && result.bunnyUrl) {
      return result.bunnyUrl;
    }
    
    if (fallback === 'cloudflare' && result.cloudflareUrl) {
      return result.cloudflareUrl;
    }

    // Return whichever is available
    return result.cloudflareUrl || result.bunnyUrl || '';
  }

  /**
   * Delete media from all CDNs
   */
  async deleteMedia(key: string): Promise<void> {
    const deletions: Promise<void>[] = [];

    if (this.config.cloudflare.enabled) {
      deletions.push(
        this.deleteFromCloudflare(key)
          .catch(error => console.error('Failed to delete from Cloudflare:', error))
      );
    }

    if (this.config.bunny.enabled) {
      deletions.push(
        this.deleteFromBunny(key)
          .catch(error => console.error('Failed to delete from Bunny:', error))
      );
    }

    await Promise.allSettled(deletions);
    
    // Clear performance cache for this key
    this.performanceCache.delete(key);
  }

  /**
   * Delete from Cloudflare R2
   */
  private async deleteFromCloudflare(key: string): Promise<void> {
    await this.config.cloudflare.bucket.delete(key);
  }

  /**
   * Delete from BunnyCDN
   */
  private async deleteFromBunny(key: string): Promise<void> {
    const { apiKey, storageZone, storageUrl } = this.config.bunny;
    
    const response = await fetch(
      `${storageUrl}/${storageZone}/${key}`,
      {
        method: 'DELETE',
        headers: {
          'AccessKey': apiKey
        }
      }
    );

    if (!response.ok && response.status !== 404) {
      throw new Error(`BunnyCDN delete failed: ${response.status}`);
    }
  }

  /**
   * Purge CDN cache
   */
  async purgeCache(key: string): Promise<void> {
    const purges: Promise<void>[] = [];

    if (this.config.bunny.enabled) {
      purges.push(this.purgeBunnyCache(key));
    }

    // Cloudflare R2 doesn't need purging (direct storage)
    // But if using Cloudflare CDN in front, add purge here

    await Promise.allSettled(purges);
    
    // Clear performance cache
    this.performanceCache.delete(key);
  }

  /**
   * Purge BunnyCDN cache
   */
  private async purgeBunnyCache(key: string): Promise<void> {
    const { apiKey, cdnUrl } = this.config.bunny;
    
    // Construct the full URL to purge
    const urlToPurge = `${cdnUrl}/${key}`;
    
    const response = await fetch(
      `https://api.bunny.net/purge?url=${encodeURIComponent(urlToPurge)}`,
      {
        method: 'POST',
        headers: {
          'AccessKey': apiKey
        }
      }
    );

    if (!response.ok) {
      console.error('BunnyCDN cache purge failed:', response.status);
    }
  }

  /**
   * Get service metrics
   */
  getMetrics(): any {
    return {
      cloudflareEnabled: this.config.cloudflare.enabled,
      bunnyEnabled: this.config.bunny.enabled,
      raceMode: this.config.raceMode || false,
      performanceCacheSize: this.performanceCache.size,
      cachedPerformance: Array.from(this.performanceCache.entries()).slice(-10)
    };
  }

  /**
   * Update configuration dynamically
   */
  updateConfig(updates: Partial<CDNConfig>): void {
    this.config = { ...this.config, ...updates };
    console.log('📝 CDN config updated:', {
      raceMode: this.config.raceMode,
      fallback: this.config.fallbackMode
    });
  }
}
