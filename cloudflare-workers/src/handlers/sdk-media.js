// SDK Media Upload Handler
// Handles file uploads (images, videos, audio) with chunking

import {
  authenticateRequest,
  buildScopedMediaPrefix,
  enforceRateLimit,
  getConfiguredMaxBytes,
  getMediaMaxBytes,
  getMediaStorage,
  isAllowedMediaType,
  jsonResponse,
  readMultipartFormData,
  validateMediaFileId,
} from './sdk-security.js';

const DEFAULT_MULTIPART_REQUEST_OVERHEAD_BYTES = 64 * 1024;
const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const MEDIA_ENCRYPTION_ALGORITHM = 'AES-GCM';
const DEFAULT_MEDIA_ENCRYPTION_KEY_ID = 'media-at-rest:v1';
const MEDIA_ENCRYPTION_AAD_PREFIX = 'decentralised-db:media';
const mediaEncryptionKeyCache = new Map();
const textEncoder = new TextEncoder();

function metadataCacheKey(fileId) {
  return `media:${fileId}:meta`;
}

function blobCacheKey(fileId) {
  return `media:${fileId}:blob`;
}

function buildPrimaryStorageKey(owner, fileId) {
  return buildScopedMediaPrefix(owner, fileId);
}

function encodeBytesToBase64(bytes) {
  let output = '';
  let chunkOutput = '';
  let index = 0;

  for (; index + 2 < bytes.length; index += 3) {
    const chunk = (bytes[index] << 16) | (bytes[index + 1] << 8) | bytes[index + 2];
    chunkOutput += BASE64_ALPHABET[(chunk >> 18) & 0x3f]
      + BASE64_ALPHABET[(chunk >> 12) & 0x3f]
      + BASE64_ALPHABET[(chunk >> 6) & 0x3f]
      + BASE64_ALPHABET[chunk & 0x3f];

    if (chunkOutput.length >= 8192) {
      output += chunkOutput;
      chunkOutput = '';
    }
  }

  const remainingBytes = bytes.length - index;
  if (remainingBytes === 1) {
    const chunk = bytes[index] << 16;
    chunkOutput += BASE64_ALPHABET[(chunk >> 18) & 0x3f]
      + BASE64_ALPHABET[(chunk >> 12) & 0x3f]
      + '==';
  } else if (remainingBytes === 2) {
    const chunk = (bytes[index] << 16) | (bytes[index + 1] << 8);
    chunkOutput += BASE64_ALPHABET[(chunk >> 18) & 0x3f]
      + BASE64_ALPHABET[(chunk >> 12) & 0x3f]
      + BASE64_ALPHABET[(chunk >> 6) & 0x3f]
      + '=';
  }

  return output + chunkOutput;
}

function decodeBase64ToBytes(value) {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function getCurrentMediaEncryptionKeyId(env) {
  const keyId = typeof env.SDK_MEDIA_ENCRYPTION_KEY_ID === 'string'
    ? env.SDK_MEDIA_ENCRYPTION_KEY_ID.trim()
    : '';
  return keyId || DEFAULT_MEDIA_ENCRYPTION_KEY_ID;
}

function getCurrentMediaEncryptionSecret(env) {
  const secret = typeof env.SDK_MEDIA_ENCRYPTION_KEY === 'string'
    ? env.SDK_MEDIA_ENCRYPTION_KEY.trim()
    : typeof env.MEDIA_ENCRYPTION_KEY === 'string'
      ? env.MEDIA_ENCRYPTION_KEY.trim()
      : '';
  if (secret.length < 32) {
    throw new Error('Media encryption key is not configured');
  }
  return secret;
}

function getMediaEncryptionSecretForKey(env, keyId) {
  const currentKeyId = getCurrentMediaEncryptionKeyId(env);
  if (keyId === currentKeyId) {
    return getCurrentMediaEncryptionSecret(env);
  }

  const rawKeyring = typeof env.SDK_MEDIA_ENCRYPTION_KEYS === 'string'
    ? env.SDK_MEDIA_ENCRYPTION_KEYS.trim()
    : '';
  if (!rawKeyring) {
    throw new Error('Media encryption key is not configured');
  }

  let parsed;
  try {
    parsed = JSON.parse(rawKeyring);
  } catch {
    throw new Error('Media encryption keyring is invalid');
  }

  const secret = typeof parsed?.[keyId] === 'string' ? parsed[keyId].trim() : '';
  if (secret.length < 32) {
    throw new Error('Media encryption key is not configured');
  }
  return secret;
}

async function importMediaEncryptionKey(secret) {
  const cacheKey = await crypto.subtle.digest('SHA-256', textEncoder.encode(secret));
  const cacheId = encodeBytesToBase64(new Uint8Array(cacheKey));
  const cached = mediaEncryptionKeyCache.get(cacheId);
  if (cached) {
    return cached;
  }

  const key = await crypto.subtle.importKey(
    'raw',
    cacheKey,
    { name: MEDIA_ENCRYPTION_ALGORITHM },
    false,
    ['encrypt', 'decrypt'],
  );
  mediaEncryptionKeyCache.set(cacheId, key);
  return key;
}

function mediaEncryptionAad(keyId, owner, fileId) {
  return textEncoder.encode(`${MEDIA_ENCRYPTION_AAD_PREFIX}:${keyId}:${owner}:${fileId}`);
}

function serializeEncryptionMetadata(encryption) {
  return {
    encrypted: true,
    algorithm: MEDIA_ENCRYPTION_ALGORITHM,
    keyId: encryption.keyId,
    iv: encryption.iv,
    originalContentType: encryption.originalContentType,
    originalSize: encryption.originalSize,
  };
}

function flattenEncryptionMetadata(encryption) {
  return {
    encrypted: 'true',
    algorithm: encryption.algorithm,
    keyId: encryption.keyId,
    iv: encryption.iv,
    originalContentType: encryption.originalContentType,
    originalSize: String(encryption.originalSize),
  };
}

function readMetadataValue(source, ...keys) {
  for (const key of keys) {
    if (source?.[key] !== undefined) {
      return source[key];
    }
  }
  return undefined;
}

function readEncryptionMetadata(source) {
  const encryption = source?.encryption && typeof source.encryption === 'object'
    ? source.encryption
    : source;
  const encryptedValue = readMetadataValue(encryption, 'encrypted');
  const encrypted = encryptedValue === true || encryptedValue === 'true';
  if (!encrypted) {
    return null;
  }

  const algorithm = readMetadataValue(encryption, 'algorithm');
  const keyId = readMetadataValue(encryption, 'keyId', 'keyid');
  const iv = readMetadataValue(encryption, 'iv');
  if (algorithm !== MEDIA_ENCRYPTION_ALGORITHM || typeof keyId !== 'string' || !keyId || typeof iv !== 'string' || !iv) {
    throw new Error('Invalid media encryption metadata');
  }

  const originalContentType = readMetadataValue(encryption, 'originalContentType', 'originalcontenttype');
  const originalSize = readMetadataValue(encryption, 'originalSize', 'originalsize');
  return {
    encrypted: true,
    algorithm,
    keyId,
    iv,
    originalContentType: typeof originalContentType === 'string'
      ? originalContentType
      : 'application/octet-stream',
    originalSize: Number(originalSize) || undefined,
  };
}

function shouldAllowLegacyPlaintextMediaReads(env) {
  return env.SDK_MEDIA_ALLOW_LEGACY_PLAINTEXT_READS === 'true';
}

async function encryptMediaBytes(bytes, env, { owner, fileId, contentType }) {
  const keyId = getCurrentMediaEncryptionKeyId(env);
  const key = await importMediaEncryptionKey(getCurrentMediaEncryptionSecret(env));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encryptedBuffer = await crypto.subtle.encrypt(
    {
      name: MEDIA_ENCRYPTION_ALGORITHM,
      iv,
      additionalData: mediaEncryptionAad(keyId, owner, fileId),
    },
    key,
    bytes,
  );
  const encryption = serializeEncryptionMetadata({
    keyId,
    iv: encodeBytesToBase64(iv),
    originalContentType: contentType,
    originalSize: bytes.byteLength,
  });

  return {
    bytes: new Uint8Array(encryptedBuffer),
    encryption,
  };
}

async function decryptMediaBytes(bytes, env, encryption, { owner, fileId }) {
  const key = await importMediaEncryptionKey(getMediaEncryptionSecretForKey(env, encryption.keyId));
  const decryptedBuffer = await crypto.subtle.decrypt(
    {
      name: MEDIA_ENCRYPTION_ALGORITHM,
      iv: decodeBase64ToBytes(encryption.iv),
      additionalData: mediaEncryptionAad(encryption.keyId, owner, fileId),
    },
    key,
    bytes,
  );
  return new Uint8Array(decryptedBuffer);
}

async function readStoredBodyBytes(body) {
  if (body instanceof Uint8Array) {
    return body;
  }
  if (body instanceof ArrayBuffer) {
    return new Uint8Array(body);
  }
  if (body instanceof ReadableStream) {
    return new Uint8Array(await new Response(body).arrayBuffer());
  }
  if (body && typeof body.arrayBuffer === 'function') {
    return new Uint8Array(await body.arrayBuffer());
  }
  throw new Error('Unsupported media object body');
}

async function materializeStoredMediaBody({ bytes, metadata, env, owner, fileId, fallbackContentType }) {
  const encryption = readEncryptionMetadata(metadata);
  if (!encryption) {
    if (shouldAllowLegacyPlaintextMediaReads(env)) {
      return {
        bytes,
        contentType: fallbackContentType || 'application/octet-stream',
      };
    }
    return { response: jsonResponse({ error: 'File not found' }, 404) };
  }

  return {
    bytes: await decryptMediaBytes(bytes, env, encryption, { owner, fileId }),
    contentType: encryption.originalContentType || fallbackContentType || 'application/octet-stream',
  };
}

function shouldRequireMediaReadAuth(_env) {
  return true;
}

function sanitizeDownloadFileName(fileName) {
  const sanitized = typeof fileName === 'string'
    ? fileName.replace(/[^A-Za-z0-9._-]+/g, '_').slice(0, 120)
    : '';
  return sanitized || 'download';
}

function shouldForceAttachment(contentType) {
  return contentType === 'image/svg+xml'
    || contentType === 'application/json'
    || contentType === 'application/octet-stream'
    || contentType.startsWith('text/');
}

function buildMediaResponseHeaders(contentType, cacheControl, fileName) {
  const headers = {
    'Content-Type': contentType || 'application/octet-stream',
    'Cache-Control': cacheControl,
    'X-Content-Type-Options': 'nosniff',
  };

  if (shouldForceAttachment(headers['Content-Type'])) {
    headers['Content-Disposition'] = `attachment; filename="${sanitizeDownloadFileName(fileName)}"`;
  }

  return headers;
}

function parseCachedJson(rawValue, label, fileId) {
  if (!rawValue) {
    return null;
  }

  try {
    return JSON.parse(rawValue);
  } catch (error) {
    console.warn(`Invalid ${label} cache payload for media ${fileId}:`, error);
    return null;
  }
}

async function buildMediaObjectResponse(object, metadata, requireReadAuth, env, owner, fileId) {
  const fallbackContentType = object.httpMetadata?.contentType || metadata?.type || 'application/octet-stream';
  const materialized = await materializeStoredMediaBody({
    bytes: await readStoredBodyBytes(object.body),
    metadata: { ...(metadata || {}), ...(object.customMetadata || {}) },
    env,
    owner,
    fileId,
    fallbackContentType,
  });
  if ('response' in materialized) {
    return materialized.response;
  }

  const cacheControl = requireReadAuth ? 'private, no-store' : 'public, max-age=31536000';

  return new Response(materialized.bytes, {
    headers: buildMediaResponseHeaders(
      materialized.contentType,
      cacheControl,
      object.customMetadata?.name || metadata?.name,
    ),
  });
}

/**
 * POST /api/media/upload
 * Upload file to R2 storage
 */
export async function handleSDKMediaUpload(request, env) {
  try {
    const auth = await authenticateRequest(request, env);
    if ('response' in auth) {
      return auth.response;
    }

    const rateLimitResponse = await enforceRateLimit(
      env,
      'SDK_MEDIA_UPLOAD_RATE_LIMITER',
      ['media', 'upload', auth.claims.sub],
      {
        error: 'Media upload rate limit exceeded',
        retryAfterSeconds: 60,
      },
    );
    if (rateLimitResponse) {
      return rateLimitResponse;
    }

    const maxBytes = getMediaMaxBytes(env);
    const maxRequestBytes = getConfiguredMaxBytes(
      env,
      'SDK_MEDIA_REQUEST_MAX_BYTES',
      maxBytes + DEFAULT_MULTIPART_REQUEST_OVERHEAD_BYTES,
    );

    const multipartResult = await readMultipartFormData(request, {
      maxBytes: maxRequestBytes,
    });
    if ('response' in multipartResult) {
      return multipartResult.response;
    }

    const { formData } = multipartResult;
    const file = formData.get('file');

    if (!file || !(file instanceof File)) {
      return jsonResponse({ error: 'No file provided' }, 400);
    }

    const contentType = file.type || 'application/octet-stream';
    if (!isAllowedMediaType(contentType)) {
      return jsonResponse({ error: 'Unsupported media type' }, 415);
    }

    if (file.size > maxBytes) {
      return jsonResponse({ error: 'File too large' }, 413);
    }

    const fileId = `${Date.now()}_${crypto.randomUUID()}`;
    const owner = auth.claims.sub;
    const key = buildPrimaryStorageKey(owner, fileId);
    const plaintext = new Uint8Array(await file.arrayBuffer());
    const prepared = await encryptMediaBytes(plaintext, env, { owner, fileId, contentType });
    const metadata = {
      key,
      owner,
      type: contentType,
      name: file.name,
      size: file.size,
      storedSize: prepared.bytes.byteLength,
      encryption: prepared.encryption,
    };

    const storage = getMediaStorage(env);
    if (storage) {
      await storage.put(key, prepared.bytes, {
        httpMetadata: {
          contentType: 'application/octet-stream',
        },
        customMetadata: {
          owner,
          fileId,
          name: sanitizeDownloadFileName(file.name),
          ...flattenEncryptionMetadata(prepared.encryption),
        },
      });

      if (env.CACHE) {
        await env.CACHE.put(metadataCacheKey(fileId), JSON.stringify(metadata), {
          expirationTtl: 60 * 60 * 24 * 30,
        });
      }

      return jsonResponse({
        url: `/api/media/${fileId}`,
        fileId,
        size: file.size,
        storedSize: prepared.bytes.byteLength,
        type: contentType,
        name: file.name,
        encrypted: true,
      }, 201);
    }

    if (!env.CACHE) {
      return jsonResponse({ error: 'Media storage is not configured' }, 500);
    }

    await env.CACHE.put(blobCacheKey(fileId), JSON.stringify({
      data: encodeBytesToBase64(prepared.bytes),
      type: 'application/octet-stream',
      name: file.name,
      size: file.size,
      storedSize: prepared.bytes.byteLength,
      owner,
      encryption: prepared.encryption,
    }), {
      expirationTtl: 86400,
    });

    await env.CACHE.put(metadataCacheKey(fileId), JSON.stringify(metadata), {
      expirationTtl: 60 * 60 * 24 * 30,
    });

    return jsonResponse({
      url: `/api/media/${fileId}`,
      fileId,
      size: file.size,
      storedSize: prepared.bytes.byteLength,
      type: contentType,
      name: file.name,
      encrypted: true,
      temporary: true,
    }, 201);

  } catch (error) {
    if (error?.message === 'Media encryption key is not configured') {
      return jsonResponse({ error: 'Media encryption is not configured' }, 503);
    }
    console.error('SDK Media Upload error:', error);
    return jsonResponse({ error: 'Upload failed' }, 500);
  }
}

/**
 * GET /api/media/:fileId
 * Retrieve uploaded file
 */
export async function handleSDKMediaGet(fileId, request, env) {
  try {
    if (!validateMediaFileId(fileId)) {
      return jsonResponse({ error: 'Invalid file id' }, 400);
    }

    const requireReadAuth = shouldRequireMediaReadAuth(env);
    let auth;
    if (requireReadAuth) {
      auth = await authenticateRequest(request, env);
      if ('response' in auth) {
        return auth.response;
      }
    }

    const storage = getMediaStorage(env);
    const primaryKey = requireReadAuth && auth?.claims?.sub
      ? buildPrimaryStorageKey(auth.claims.sub, fileId)
      : null;

    if (storage && primaryKey) {
      const object = await storage.get(primaryKey);
      if (object) {
        return await buildMediaObjectResponse(object, null, requireReadAuth, env, auth.claims.sub, fileId);
      }
    }

    const rawMetadata = env.CACHE ? await env.CACHE.get(metadataCacheKey(fileId)) : null;
    const metadata = parseCachedJson(rawMetadata, 'metadata', fileId);

    if (requireReadAuth && metadata?.owner && auth.claims.sub !== metadata.owner) {
      return jsonResponse({ error: 'Forbidden' }, 403);
    }

    // Try legacy R2 key lookup after the owner-scoped key misses.
    if (storage && metadata?.key && metadata.key !== primaryKey) {
      if (!requireReadAuth || metadata?.owner === auth.claims.sub) {
        const object = await storage.get(metadata.key);
        if (object) {
          return await buildMediaObjectResponse(object, metadata, requireReadAuth, env, metadata.owner, fileId);
        }
      } else if (requireReadAuth && !metadata?.owner) {
        return jsonResponse({ error: 'File not found' }, 404);
      }
    }

    // Try KV fallback
    const cached = parseCachedJson(
      env.CACHE ? await env.CACHE.get(blobCacheKey(fileId)) : null,
      'blob',
      fileId,
    );
    if (cached) {
      if (requireReadAuth) {
        const confirmedOwner = metadata?.owner || cached.owner || null;
        if (!confirmedOwner) {
          return jsonResponse({ error: 'File not found' }, 404);
        }
        if (auth.claims.sub !== confirmedOwner) {
          return jsonResponse({ error: 'Forbidden' }, 403);
        }
      }

      const { data, type, name } = cached;
      const confirmedOwner = metadata?.owner || cached.owner;
      const materialized = await materializeStoredMediaBody({
        bytes: decodeBase64ToBytes(data),
        metadata: cached,
        env,
        owner: confirmedOwner,
        fileId,
        fallbackContentType: type,
      });
      if ('response' in materialized) {
        return materialized.response;
      }
      const cacheControl = requireReadAuth ? 'private, no-store' : 'public, max-age=3600';

      return new Response(materialized.bytes, {
        headers: buildMediaResponseHeaders(materialized.contentType, cacheControl, metadata?.name || name),
      });
    }

    return jsonResponse({ error: 'File not found' }, 404);

  } catch (error) {
    if (error?.message === 'Media encryption key is not configured' || error?.message === 'Media encryption keyring is invalid') {
      return jsonResponse({ error: 'Media encryption is not configured' }, 503);
    }
    console.error('SDK Media Get error:', error);
    return jsonResponse({ error: 'Retrieval failed' }, 500);
  }
}
