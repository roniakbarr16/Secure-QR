import { sha256 } from './sha256';

export type KeyMode = 'passphrase' | 'hex';

export interface KeyStrengthInfo {
  level: 'lemah' | 'sedang' | 'kuat';
  score: number;
  label: string;
  entropyBits: number;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error('Format heksadesimal tidak valid (harus karakter 0-9 atau a-f dengan panjang genap).');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export function deriveAes256Key(input: string, mode: KeyMode): Uint8Array {
  if (mode === 'hex') {
    const clean = input.trim();
    if (clean.length !== 64) {
      throw new Error(
        `Kunci Raw Hex AES-256 harus tepat 64 karakter heksadesimal (32 byte), saat ini ${clean.length} karakter.`
      );
    }
    if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
      throw new Error('Kunci Raw Hex hanya boleh berisi karakter heksadesimal (0-9, a-f, A-F).');
    }
    return hexToBytes(clean);
  }

  if (input.length === 0) {
    throw new Error('Kunci rahasia (passphrase) tidak boleh kosong.');
  }

  const utf8Bytes = new TextEncoder().encode(input);
  return sha256(utf8Bytes);
}

export function estimateKeyStrength(input: string, mode: KeyMode): KeyStrengthInfo {
  if (!input) {
    return { level: 'lemah', score: 0, label: 'Belum diisi', entropyBits: 0 };
  }

  if (mode === 'hex') {
    const clean = input.trim();
    const valid = /^[0-9a-fA-F]{64}$/.test(clean);
    if (!valid) {
      return {
        level: 'lemah',
        score: Math.min(40, Math.round((clean.length / 64) * 40)),
        label: `Raw Hex belum lengkap (${clean.length}/64)`,
        entropyBits: clean.length * 4,
      };
    }
    const uniqueHexChars = new Set(clean.toLowerCase()).size;
    if (uniqueHexChars <= 2) {
      return { level: 'lemah', score: 30, label: 'Pola Hex Terlalu Monoton', entropyBits: 64 };
    }
    return { level: 'kuat', score: 100, label: 'Kunci 256-bit Valid', entropyBits: 256 };
  }

  let poolSize = 0;
  if (/[a-z]/.test(input)) poolSize += 26;
  if (/[A-Z]/.test(input)) poolSize += 26;
  if (/[0-9]/.test(input)) poolSize += 10;
  if (/[^a-zA-Z0-9]/.test(input)) poolSize += 32;

  const entropyBits = Math.round(input.length * Math.log2(Math.max(poolSize, 2)));
  const score = Math.min(100, Math.round((entropyBits / 80) * 100));

  if (entropyBits < 40 || input.length < 6) {
    return { level: 'lemah', score: Math.min(score, 35), label: 'Lemah', entropyBits };
  }
  if (entropyBits < 70 || input.length < 12) {
    return { level: 'sedang', score: Math.max(45, Math.min(score, 74)), label: 'Sedang', entropyBits };
  }
  return { level: 'kuat', score: Math.max(75, score), label: 'Kuat', entropyBits };
}
