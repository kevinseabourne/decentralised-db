import { describe, expect, it, vi } from 'vitest';

import { MultiCDNMediaService, type CDNConfig } from './multi-cdn-media-service';

function createConfig(overrides: Partial<CDNConfig> = {}): CDNConfig {
  return {
    cloudflare: {
      enabled: true,
      bucket: {
        put: vi.fn(async () => undefined),
      },
      publicUrl: 'https://r2.example.test',
      customDomain: 'https://cdn.example.test',
    },
    bunny: {
      enabled: false,
      apiKey: 'bunny-key',
      storageZone: 'media',
      pullZone: 'media-pull',
      storageUrl: 'https://storage.bunnycdn.com',
      cdnUrl: 'https://media.b-cdn.net',
    },
    fallbackMode: 'cloudflare',
    ...overrides,
  };
}

describe('MultiCDNMediaService encrypted uploads', () => {
  it('fails closed before upload when no encryption key or explicit bypass is configured', async () => {
    const config = createConfig();
    const service = new MultiCDNMediaService(config);

    await expect(
      service.uploadMedia(new TextEncoder().encode('raw medical media').buffer, 'media/patient-note.txt', {
        contentType: 'text/plain',
      }),
    ).rejects.toThrow('requires CDN encryption key');
    expect(config.cloudflare.bucket.put).not.toHaveBeenCalled();
  });

  it('encrypts media bytes and stores encryption metadata before returning public CDN URLs', async () => {
    const config = createConfig({
      encryption: {
        key: '32-byte-minimum-cdn-media-encryption-key',
        keyId: 'media-test-key:v1',
      },
    });
    const service = new MultiCDNMediaService(config);
    const raw = new TextEncoder().encode('raw patient scan bytes').buffer;

    const result = await service.uploadMedia(raw, 'media/patient-scan.bin', {
      contentType: 'text/plain',
      metadata: { userId: 'user-1' },
    });

    expect(config.cloudflare.bucket.put).toHaveBeenCalledTimes(1);
    const [key, storedBody, putOptions] = config.cloudflare.bucket.put.mock.calls[0];
    expect(key).toBe('media/patient-scan.bin');
    expect(Buffer.from(storedBody).includes(Buffer.from('raw patient scan bytes'))).toBe(false);
    expect(storedBody.byteLength).toBeGreaterThan(raw.byteLength);
    expect(putOptions).toMatchObject({
      httpMetadata: {
        contentType: 'application/octet-stream',
      },
      customMetadata: {
        encrypted: 'true',
        algorithm: 'AES-GCM',
        keyId: 'media-test-key:v1',
        originalContentType: 'text/plain',
        userId: 'user-1',
      },
    });
    expect(typeof putOptions.customMetadata.iv).toBe('string');
    expect(result).toMatchObject({
      primaryUrl: 'https://cdn.example.test/media/patient-scan.bin',
      size: raw.byteLength,
      storedSize: storedBody.byteLength,
      contentType: 'application/octet-stream',
      encryption: {
        encrypted: true,
        algorithm: 'AES-GCM',
        keyId: 'media-test-key:v1',
        originalContentType: 'text/plain',
      },
      cdnStatus: {
        cloudflare: 'success',
        bunny: 'disabled',
      },
    });
  });

  it('allows explicitly pre-encrypted payloads with required encryption metadata', async () => {
    const config = createConfig();
    const service = new MultiCDNMediaService(config);
    const encryptedBody = new Uint8Array([1, 2, 3, 4]).buffer;

    const result = await service.uploadMedia(encryptedBody, 'media/already-encrypted.bin', {
      alreadyEncrypted: true,
      contentType: 'application/octet-stream',
      encryptionMetadata: {
        encrypted: true,
        algorithm: 'AES-256-GCM',
        keyId: 'external:v1',
        iv: 'iv-base64',
        authTag: 'tag-base64',
        originalContentType: 'image/png',
      },
      metadata: { type: 'encrypted-image' },
    });

    expect(config.cloudflare.bucket.put).toHaveBeenCalledTimes(1);
    const [, storedBody, putOptions] = config.cloudflare.bucket.put.mock.calls[0];
    expect(new Uint8Array(storedBody)).toEqual(new Uint8Array(encryptedBody));
    expect(putOptions.customMetadata).toMatchObject({
      encrypted: 'true',
      algorithm: 'AES-256-GCM',
      keyId: 'external:v1',
      iv: 'iv-base64',
      authTag: 'tag-base64',
      originalContentType: 'image/png',
      type: 'encrypted-image',
    });
    expect(result.encryption).toMatchObject({
      encrypted: true,
      algorithm: 'AES-256-GCM',
      keyId: 'external:v1',
      iv: 'iv-base64',
      authTag: 'tag-base64',
      originalContentType: 'image/png',
    });
  });
});
