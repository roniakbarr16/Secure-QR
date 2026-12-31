import {
  decryptAes256Cbc,
  encryptAes256Cbc,
  type AesRoundSnapshot,
} from './aes256';
import { bytesToHex, deriveAes256Key, type KeyMode } from './keyUtils';

export const PAYLOAD_PREFIX = 'SQR1:';
export const MAX_PLAINTEXT_BYTES = 1500;
export const RECOMMENDED_PLAINTEXT_BYTES = 1000;
export const MAX_PLAINTEXT_CHARS = MAX_PLAINTEXT_BYTES;
export const RECOMMENDED_PLAINTEXT_CHARS = RECOMMENDED_PLAINTEXT_BYTES;

export interface EncryptedPayloadResult {
  payload: string;
  ivHex: string;
  ciphertextHex: string;
  ciphertextBase64: string;
  plaintextBytes: number;
  ciphertextBytes: number;
  elapsedMs: number;
  firstBlockTrace?: AesRoundSnapshot[];
}

export interface DecryptedPayloadResult {
  plaintext: string;
  ivHex: string;
  ciphertextBytes: number;
  elapsedMs: number;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.trim();
  if (!clean || clean.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) {
    throw new Error('Format Base64 pada payload QR tidak valid atau rusak.');
  }
  try {
    const binary = atob(clean);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    throw new Error('Format Base64 pada payload QR gagal didekode.');
  }
}

export function estimateQrDensity(charCount: number): 'rendah' | 'sedang' | 'padat' {
  if (charCount <= 300) return 'rendah';
  if (charCount <= RECOMMENDED_PLAINTEXT_CHARS) return 'sedang';
  return 'padat';
}

export function inspectQrPayload(payload: string): {
  isSecureQr: boolean;
  ivHex?: string;
  ciphertextBytes?: number;
  error?: string;
} {
  const trimmed = payload.trim();
  if (!trimmed) {
    return { isSecureQr: false, error: 'Payload QR kosong.' };
  }
  if (!trimmed.startsWith(PAYLOAD_PREFIX)) {
    return {
      isSecureQr: false,
      error: `QR ini bukan Secure QR terenkripsi (tidak memiliki awalan "${PAYLOAD_PREFIX}"). Isi QR terbaca sebagai teks/URL biasa.`,
    };
  }
  try {
    const combined = base64ToBytes(trimmed.slice(PAYLOAD_PREFIX.length));
    if (combined.length < 32) {
      return {
        isSecureQr: false,
        error: 'Payload SQR1 terlalu pendek (minimal 32 byte: 16 byte IV + minimal 1 blok ciphertext).',
      };
    }
    const ctLen = combined.length - 16;
    if (ctLen % 16 !== 0) {
      return {
        isSecureQr: false,
        error: 'Panjang ciphertext pada payload SQR1 bukan kelipatan 16 byte (data rusak/terpotong).',
      };
    }
    return {
      isSecureQr: true,
      ivHex: bytesToHex(combined.subarray(0, 16)),
      ciphertextBytes: ctLen,
    };
  } catch (err) {
    return {
      isSecureQr: false,
      error: err instanceof Error ? err.message : 'Payload SQR1 tidak valid.',
    };
  }
}

export function encryptToQrPayload(
  plaintext: string,
  keyInput: string,
  keyMode: KeyMode,
  options?: { iv?: Uint8Array; includeTrace?: boolean }
): EncryptedPayloadResult {
  if (plaintext.length === 0) {
    throw new Error('Plaintext tidak boleh kosong.');
  }

  const ptBytes = new TextEncoder().encode(plaintext);
  if (ptBytes.length > MAX_PLAINTEXT_BYTES) {
    throw new Error(
      `Plaintext melebihi batas kapasitas QR Code (maksimal ${MAX_PLAINTEXT_BYTES} byte UTF-8, saat ini ${ptBytes.length} byte).`
    );
  }

  const start = performance.now();
  const key32 = deriveAes256Key(keyInput, keyMode);
  const { iv, ciphertext, firstBlockTrace } = encryptAes256Cbc(ptBytes, key32, options);

  const combined = new Uint8Array(iv.length + ciphertext.length);
  combined.set(iv, 0);
  combined.set(ciphertext, iv.length);

  const ciphertextBase64 = bytesToBase64(combined);
  const payload = `${PAYLOAD_PREFIX}${ciphertextBase64}`;
  const elapsedMs = performance.now() - start;

  return {
    payload,
    ivHex: bytesToHex(iv),
    ciphertextHex: bytesToHex(ciphertext),
    ciphertextBase64,
    plaintextBytes: ptBytes.length,
    ciphertextBytes: ciphertext.length,
    elapsedMs,
    firstBlockTrace,
  };
}

export function decryptFromQrPayload(
  payload: string,
  keyInput: string,
  keyMode: KeyMode
): DecryptedPayloadResult {
  const inspection = inspectQrPayload(payload);
  if (!inspection.isSecureQr) {
    throw new Error(inspection.error || 'Format payload QR tidak valid.');
  }

  const start = performance.now();
  const key32 = deriveAes256Key(keyInput, keyMode);
  const combined = base64ToBytes(payload.trim().slice(PAYLOAD_PREFIX.length));
  const iv = combined.subarray(0, 16);
  const ciphertext = combined.subarray(16);

  let ptBytes: Uint8Array;
  try {
    ptBytes = decryptAes256Cbc(ciphertext, key32, iv);
  } catch (err) {
    const msg = err instanceof Error ? err.message : '';
    throw new Error(
      msg || 'Dekripsi gagal: kunci rahasia salah atau data QR Code telah rusak/dimodifikasi.'
    );
  }

  let plaintext: string;
  try {
    plaintext = new TextDecoder('utf-8', { fatal: true }).decode(ptBytes);
  } catch {
    throw new Error(
      'Dekripsi gagal: hasil byte tidak membentuk teks UTF-8 yang valid (kunci rahasia salah atau ciphertext dimodifikasi).'
    );
  }

  const elapsedMs = performance.now() - start;
  return {
    plaintext,
    ivHex: bytesToHex(iv),
    ciphertextBytes: ciphertext.length,
    elapsedMs,
  };
}
