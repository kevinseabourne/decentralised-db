import {
  configureRuntimeCryptoProvider,
  type RuntimeCryptoProvider,
} from '../utils/runtime-crypto';

export interface ExpoCryptoModuleLike {
  getRandomValues<T extends Uint8Array>(typedArray: T): T;
  randomUUID(): string;
}

export function createExpoCryptoProvider(cryptoModule: ExpoCryptoModuleLike): RuntimeCryptoProvider {
  return {
    getRandomValues<T extends Uint8Array>(typedArray: T): T {
      return cryptoModule.getRandomValues(typedArray);
    },
    randomUUID(): string {
      return cryptoModule.randomUUID();
    },
  };
}

export function configureExpoCrypto(cryptoModule: ExpoCryptoModuleLike): void {
  configureRuntimeCryptoProvider(createExpoCryptoProvider(cryptoModule));
}
