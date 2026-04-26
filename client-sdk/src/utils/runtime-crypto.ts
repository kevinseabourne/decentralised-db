export interface RuntimeCryptoProvider {
  getRandomValues<T extends Uint8Array>(typedArray: T): T;
  randomUUID?(): string;
}

let configuredProvider: RuntimeCryptoProvider | null = null;

export function configureRuntimeCryptoProvider(provider: RuntimeCryptoProvider | null): void {
  configuredProvider = provider;
}

export function getRuntimeCryptoProvider(): RuntimeCryptoProvider | null {
  return configuredProvider;
}

export function fillRandomValues<T extends Uint8Array>(typedArray: T): T {
  if (configuredProvider) {
    return configuredProvider.getRandomValues(typedArray);
  }

  const globalCrypto = globalThis.crypto;
  if (globalCrypto?.getRandomValues) {
    return globalCrypto.getRandomValues(typedArray);
  }

  throw new Error('No secure random source is configured for this runtime');
}

export function getRandomBytes(length: number): Uint8Array {
  const bytes = new Uint8Array(length);
  return fillRandomValues(bytes);
}

export function generateRuntimeUuid(): string {
  if (configuredProvider?.randomUUID) {
    return configuredProvider.randomUUID();
  }

  if (globalThis.crypto?.randomUUID) {
    return globalThis.crypto.randomUUID();
  }

  const bytes = getRandomBytes(16);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;

  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
