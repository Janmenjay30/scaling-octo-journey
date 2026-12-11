export const CHUNK_SIZE = 32 * 1024; // 32 KB plaintext per WebRTC frame

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function toBase64Url(b64: string): string {
  return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64Url(b64Url: string): string {
  let b64 = b64Url.replace(/-/g, '+').replace(/_/g, '/');
  while (b64.length % 4 !== 0) b64 += '=';
  return b64;
}

export async function generateFileKey(): Promise<CryptoKey> {
  return crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt'],
  );
}

export async function exportKeyBase64(key: CryptoKey): Promise<string> {
  const raw = await crypto.subtle.exportKey('raw', key);
  return bytesToBase64(new Uint8Array(raw));
}

export async function importKeyBase64(b64: string): Promise<CryptoKey> {
  const bytes = base64ToBytes(b64);
  return crypto.subtle.importKey('raw', bytes, { name: 'AES-GCM', length: 256 }, false, [
    'encrypt',
    'decrypt',
  ]);
}

function makeAad(fileId: string, chunkIndex: number): Uint8Array<ArrayBuffer> {
  const encoded = new TextEncoder().encode(`${fileId}:${chunkIndex}`);
  return new Uint8Array(encoded);
}

/**
 * Encrypts a single plaintext chunk with AES-256-GCM.
 * Frame layout: [4B big-endian chunkIndex][12B random IV][ciphertext + 16B GCM tag]
 */
export async function encryptChunk(
  key: CryptoKey,
  fileId: string,
  chunkIndex: number,
  plainBuffer: ArrayBuffer,
): Promise<Uint8Array<ArrayBuffer>> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: makeAad(fileId, chunkIndex),
    },
    key,
    plainBuffer,
  );

  const cipherBytes = new Uint8Array(ciphertext);
  const frame = new Uint8Array(4 + 12 + cipherBytes.length);
  new DataView(frame.buffer).setUint32(0, chunkIndex, false);
  frame.set(iv, 4);
  frame.set(cipherBytes, 16);
  return frame;
}

/**
 * Decrypts a frame produced by `encryptChunk` and verifies chunk index via AAD.
 */
export async function decryptChunk(
  key: CryptoKey,
  fileId: string,
  frameBuffer: ArrayBuffer,
): Promise<{ chunkIndex: number; data: Uint8Array }> {
  const view = new DataView(frameBuffer);
  const chunkIndex = view.getUint32(0, false);
  const iv = new Uint8Array(frameBuffer, 4, 12);
  const ciphertext = new Uint8Array(frameBuffer, 16);

  const plaintext = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: makeAad(fileId, chunkIndex),
    },
    key,
    ciphertext,
  );

  return { chunkIndex, data: new Uint8Array(plaintext) };
}

async function deriveMasterKek(passphrase: string, salt: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey'],
  );
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt,
      iterations: 600_000,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

/**
 * Envelope-encrypts the user's file manifest using a passphrase-derived Master KEK.
 */
export async function encryptVault(
  passphrase: string,
  payload: unknown,
): Promise<{ saltB64: string; ivB64: string; ciphertextB64: string }> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const kek = await deriveMasterKek(passphrase, salt);
  const encoded = new TextEncoder().encode(JSON.stringify(payload));
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, kek, encoded);

  return {
    saltB64: bytesToBase64(salt),
    ivB64: bytesToBase64(iv),
    ciphertextB64: bytesToBase64(new Uint8Array(ciphertext)),
  };
}

export async function decryptVault<T>(
  passphrase: string,
  vault: { saltB64: string; ivB64: string; ciphertextB64: string },
): Promise<T> {
  const salt = base64ToBytes(vault.saltB64);
  const iv = base64ToBytes(vault.ivB64);
  const ciphertext = base64ToBytes(vault.ciphertextB64);
  const kek = await deriveMasterKek(passphrase, salt);
  const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, kek, ciphertext);
  return JSON.parse(new TextDecoder().decode(plaintext)) as T;
}
