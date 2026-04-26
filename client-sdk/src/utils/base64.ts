const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

export function bytesToBase64(bytes: Uint8Array): string {
  let output = '';

  for (let index = 0; index < bytes.length; index += 3) {
    const a = bytes[index] ?? 0;
    const b = bytes[index + 1] ?? 0;
    const c = bytes[index + 2] ?? 0;
    const chunk = (a << 16) | (b << 8) | c;

    output += BASE64_ALPHABET[(chunk >> 18) & 63];
    output += BASE64_ALPHABET[(chunk >> 12) & 63];
    output += index + 1 < bytes.length ? BASE64_ALPHABET[(chunk >> 6) & 63] : '=';
    output += index + 2 < bytes.length ? BASE64_ALPHABET[chunk & 63] : '=';
  }

  return output;
}

export function base64ToBytes(value: string): Uint8Array {
  const normalized = value.replace(/\s+/g, '');
  if (normalized.length % 4 !== 0) {
    throw new Error('Invalid base64 input length');
  }

  const output: number[] = [];

  for (let index = 0; index < normalized.length; index += 4) {
    const chars = normalized.slice(index, index + 4);
    const values = Array.from(chars).map((char) => {
      if (char === '=') {
        return 0;
      }

      const position = BASE64_ALPHABET.indexOf(char);
      if (position === -1) {
        throw new Error('Invalid base64 character');
      }

      return position;
    });

    const chunk = (values[0] << 18) | (values[1] << 12) | (values[2] << 6) | values[3];
    output.push((chunk >> 16) & 0xff);

    if (chars[2] !== '=') {
      output.push((chunk >> 8) & 0xff);
    }
    if (chars[3] !== '=') {
      output.push(chunk & 0xff);
    }
  }

  return Uint8Array.from(output);
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}
