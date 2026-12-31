/**
 * Implementasi Manual AES-256-CBC (1 Layer) sesuai standar NIST FIPS 197.
 *
 * Parameter AES-256:
 * - Ukuran Blok  : 128 bit (16 byte, Nb = 4 word)
 * - Ukuran Kunci : 256 bit (32 byte, Nk = 8 word)
 * - Jumlah Ronde : 14 ronde (Nr = 14)
 * - Mode Operasi : CBC (Cipher Block Chaining) + PKCS#7 Padding
 *
 * Ditulis 100% manual tanpa library kriptografi eksternal.
 */

import { bytesToHex } from './keyUtils';

export interface AesRoundSnapshot {
  round: number;
  label: string;
  stateHex: string;
  matrix: string[][];
}

export interface AesCbcResult {
  iv: Uint8Array;
  ciphertext: Uint8Array;
  firstBlockTrace?: AesRoundSnapshot[];
}

const NB = 4;
const NK = 8;
const NR = 14;
const BLOCK_SIZE = 16;

// Tabel substitusi S-Box resmi NIST FIPS 197 (Figure 7)
const S_BOX = new Uint8Array([
  0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
  0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
  0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
  0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
  0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
  0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
  0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
  0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
  0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
  0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
  0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
  0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
  0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
  0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
  0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
  0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]);

// Tabel invers S-Box resmi NIST FIPS 197 (Figure 14)
const INV_S_BOX = new Uint8Array([
  0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
  0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
  0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
  0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
  0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
  0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
  0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
  0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
  0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
  0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
  0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
  0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
  0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
  0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
  0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
  0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
]);

// Konstanta ronde (Rcon) untuk Key Expansion AES-256 (indeks 1..7)
const RCON = new Uint8Array([0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]);

/** Perkalian Galois Field GF(2^8) modulo polinomial tak-tereduksi x^8 + x^4 + x^3 + x + 1 (0x11b). */
function gmul(a: number, b: number): number {
  let p = 0;
  let aa = a;
  let bb = b;
  for (let i = 0; i < 8; i++) {
    if ((bb & 1) !== 0) {
      p ^= aa;
    }
    const hiBit = aa & 0x80;
    aa = (aa << 1) & 0xff;
    if (hiBit !== 0) {
      aa ^= 0x1b;
    }
    bb >>>= 1;
  }
  return p;
}

/** Mengubah 16-byte state (column-major) menjadi matriks 4x4 hex untuk visualisasi. */
function stateToMatrix(state: Uint8Array): string[][] {
  const matrix: string[][] = [];
  for (let row = 0; row < 4; row++) {
    const line: string[] = [];
    for (let col = 0; col < 4; col++) {
      line.push(state[col * 4 + row].toString(16).padStart(2, '0'));
    }
    matrix.push(line);
  }
  return matrix;
}

/** Ekspansi kunci AES-256: 32 byte -> 240 byte (15 round keys @ 16 byte). */
export function keyExpansion(key32: Uint8Array): Uint8Array {
  if (key32.length !== 32) {
    throw new Error(`Kunci AES-256 harus tepat 32 byte (256 bit), diterima ${key32.length} byte.`);
  }

  const totalWords = NB * (NR + 1); // 60 word = 240 byte
  const expanded = new Uint8Array(totalWords * 4);
  expanded.set(key32);

  const temp = new Uint8Array(4);
  let wordIdx = NK;

  while (wordIdx < totalWords) {
    const prevOffset = (wordIdx - 1) * 4;
    temp[0] = expanded[prevOffset];
    temp[1] = expanded[prevOffset + 1];
    temp[2] = expanded[prevOffset + 2];
    temp[3] = expanded[prevOffset + 3];

    if (wordIdx % NK === 0) {
      // RotWord + SubWord + Rcon
      const t0 = temp[0];
      temp[0] = S_BOX[temp[1]] ^ RCON[wordIdx / NK];
      temp[1] = S_BOX[temp[2]];
      temp[2] = S_BOX[temp[3]];
      temp[3] = S_BOX[t0];
    } else if (wordIdx % NK === 4) {
      // Khusus AES-256 (Nk > 6): SubWord tambahan saat wordIdx mod 8 == 4
      temp[0] = S_BOX[temp[0]];
      temp[1] = S_BOX[temp[1]];
      temp[2] = S_BOX[temp[2]];
      temp[3] = S_BOX[temp[3]];
    }

    const baseOffset = (wordIdx - NK) * 4;
    const outOffset = wordIdx * 4;
    expanded[outOffset] = expanded[baseOffset] ^ temp[0];
    expanded[outOffset + 1] = expanded[baseOffset + 1] ^ temp[1];
    expanded[outOffset + 2] = expanded[baseOffset + 2] ^ temp[2];
    expanded[outOffset + 3] = expanded[baseOffset + 3] ^ temp[3];

    wordIdx++;
  }

  return expanded;
}

function addRoundKey(state: Uint8Array, roundKeys: Uint8Array, round: number): void {
  const offset = round * BLOCK_SIZE;
  for (let i = 0; i < BLOCK_SIZE; i++) {
    state[i] ^= roundKeys[offset + i];
  }
}

function subBytes(state: Uint8Array): void {
  for (let i = 0; i < BLOCK_SIZE; i++) {
    state[i] = S_BOX[state[i]];
  }
}

function invSubBytes(state: Uint8Array): void {
  for (let i = 0; i < BLOCK_SIZE; i++) {
    state[i] = INV_S_BOX[state[i]];
  }
}

function shiftRows(state: Uint8Array): void {
  // Baris 1 geser kiri 1
  let t = state[1];
  state[1] = state[5];
  state[5] = state[9];
  state[9] = state[13];
  state[13] = t;

  // Baris 2 geser kiri 2
  t = state[2];
  state[2] = state[10];
  state[10] = t;
  t = state[6];
  state[6] = state[14];
  state[14] = t;

  // Baris 3 geser kiri 3 (sama dengan geser kanan 1)
  t = state[15];
  state[15] = state[11];
  state[11] = state[7];
  state[7] = state[3];
  state[3] = t;
}

function invShiftRows(state: Uint8Array): void {
  // Baris 1 geser kanan 1
  let t = state[13];
  state[13] = state[9];
  state[9] = state[5];
  state[5] = state[1];
  state[1] = t;

  // Baris 2 geser kanan 2
  t = state[2];
  state[2] = state[10];
  state[10] = t;
  t = state[6];
  state[6] = state[14];
  state[14] = t;

  // Baris 3 geser kanan 3 (geser kiri 1)
  t = state[3];
  state[3] = state[7];
  state[7] = state[11];
  state[11] = state[15];
  state[15] = t;
}

function mixColumns(state: Uint8Array): void {
  for (let col = 0; col < 4; col++) {
    const i = col * 4;
    const s0 = state[i];
    const s1 = state[i + 1];
    const s2 = state[i + 2];
    const s3 = state[i + 3];

    state[i] = gmul(0x02, s0) ^ gmul(0x03, s1) ^ s2 ^ s3;
    state[i + 1] = s0 ^ gmul(0x02, s1) ^ gmul(0x03, s2) ^ s3;
    state[i + 2] = s0 ^ s1 ^ gmul(0x02, s2) ^ gmul(0x03, s3);
    state[i + 3] = gmul(0x03, s0) ^ s1 ^ s2 ^ gmul(0x02, s3);
  }
}

function invMixColumns(state: Uint8Array): void {
  for (let col = 0; col < 4; col++) {
    const i = col * 4;
    const s0 = state[i];
    const s1 = state[i + 1];
    const s2 = state[i + 2];
    const s3 = state[i + 3];

    state[i] = gmul(0x0e, s0) ^ gmul(0x0b, s1) ^ gmul(0x0d, s2) ^ gmul(0x09, s3);
    state[i + 1] = gmul(0x09, s0) ^ gmul(0x0e, s1) ^ gmul(0x0b, s2) ^ gmul(0x0d, s3);
    state[i + 2] = gmul(0x0d, s0) ^ gmul(0x09, s1) ^ gmul(0x0e, s2) ^ gmul(0x0b, s3);
    state[i + 3] = gmul(0x0b, s0) ^ gmul(0x0d, s1) ^ gmul(0x09, s2) ^ gmul(0x0e, s3);
  }
}

/** Enkripsi 1 blok 16-byte dengan AES-256 (14 ronde). */
export function encryptBlock(block16: Uint8Array, roundKeys: Uint8Array): Uint8Array {
  if (block16.length !== BLOCK_SIZE) {
    throw new Error('Ukuran blok AES harus tepat 16 byte.');
  }
  const state = new Uint8Array(block16);

  addRoundKey(state, roundKeys, 0);

  for (let round = 1; round < NR; round++) {
    subBytes(state);
    shiftRows(state);
    mixColumns(state);
    addRoundKey(state, roundKeys, round);
  }

  subBytes(state);
  shiftRows(state);
  addRoundKey(state, roundKeys, NR);

  return state;
}

/** Dekripsi 1 blok 16-byte dengan AES-256 (14 ronde). */
export function decryptBlock(block16: Uint8Array, roundKeys: Uint8Array): Uint8Array {
  if (block16.length !== BLOCK_SIZE) {
    throw new Error('Ukuran blok AES harus tepat 16 byte.');
  }
  const state = new Uint8Array(block16);

  addRoundKey(state, roundKeys, NR);

  for (let round = NR - 1; round >= 1; round--) {
    invShiftRows(state);
    invSubBytes(state);
    addRoundKey(state, roundKeys, round);
    invMixColumns(state);
  }

  invShiftRows(state);
  invSubBytes(state);
  addRoundKey(state, roundKeys, 0);

  return state;
}

/** Enkripsi 1 blok 16-byte sekaligus merekam state matriks 4x4 pada setiap ronde. */
export function encryptBlockWithTrace(
  block16: Uint8Array,
  key32: Uint8Array
): { ciphertext: Uint8Array; trace: AesRoundSnapshot[] } {
  if (block16.length !== BLOCK_SIZE) {
    throw new Error('Ukuran blok AES harus tepat 16 byte.');
  }
  const roundKeys = keyExpansion(key32);
  const state = new Uint8Array(block16);
  const trace: AesRoundSnapshot[] = [
    {
      round: -1,
      label: 'Input Blok (Setelah XOR IV)',
      stateHex: bytesToHex(state),
      matrix: stateToMatrix(state),
    },
  ];

  addRoundKey(state, roundKeys, 0);
  trace.push({
    round: 0,
    label: 'Initial AddRoundKey (Ronde 0)',
    stateHex: bytesToHex(state),
    matrix: stateToMatrix(state),
  });

  for (let round = 1; round < NR; round++) {
    subBytes(state);
    shiftRows(state);
    mixColumns(state);
    addRoundKey(state, roundKeys, round);
    trace.push({
      round,
      label: `Ronde ${round} (SubBytes → ShiftRows → MixColumns → AddRoundKey)`,
      stateHex: bytesToHex(state),
      matrix: stateToMatrix(state),
    });
  }

  subBytes(state);
  shiftRows(state);
  addRoundKey(state, roundKeys, NR);
  trace.push({
    round: NR,
    label: `Ronde ${NR} Final (SubBytes → ShiftRows → AddRoundKey)`,
    stateHex: bytesToHex(state),
    matrix: stateToMatrix(state),
  });

  return { ciphertext: state, trace };
}

/** Menambahkan padding PKCS#7 agar panjang data selalu kelipatan blockSize (16 byte). */
export function pkcs7Pad(data: Uint8Array, blockSize = BLOCK_SIZE): Uint8Array {
  const padLen = blockSize - (data.length % blockSize);
  const padded = new Uint8Array(data.length + padLen);
  padded.set(data);
  padded.fill(padLen, data.length);
  return padded;
}

/** Menghapus & memvalidasi ketat padding PKCS#7. */
export function pkcs7Unpad(data: Uint8Array, blockSize = BLOCK_SIZE): Uint8Array {
  if (data.length === 0 || data.length % blockSize !== 0) {
    throw new Error('Dekripsi gagal: panjang ciphertext bukan kelipatan blok 16 byte.');
  }
  const padLen = data[data.length - 1];
  if (padLen < 1 || padLen > blockSize) {
    throw new Error('Dekripsi gagal: padding PKCS#7 tidak valid (kunci salah atau ciphertext rusak).');
  }
  for (let i = data.length - padLen; i < data.length; i++) {
    if (data[i] !== padLen) {
      throw new Error('Dekripsi gagal: padding PKCS#7 tidak konsisten (kunci salah atau ciphertext dimodifikasi).');
    }
  }
  return data.slice(0, data.length - padLen);
}

/** Enkripsi data byte sembarang dengan AES-256 mode CBC + PKCS#7 padding. */
export function encryptAes256Cbc(
  plaintext: Uint8Array,
  key32: Uint8Array,
  options?: { iv?: Uint8Array; includeTrace?: boolean }
): AesCbcResult {
  const iv = options?.iv ? new Uint8Array(options.iv) : crypto.getRandomValues(new Uint8Array(BLOCK_SIZE));
  if (iv.length !== BLOCK_SIZE) {
    throw new Error(`IV AES-256-CBC harus tepat 16 byte, diterima ${iv.length} byte.`);
  }

  const roundKeys = keyExpansion(key32);
  const padded = pkcs7Pad(plaintext, BLOCK_SIZE);
  const ciphertext = new Uint8Array(padded.length);
  let prevBlock = iv;
  let firstBlockTrace: AesRoundSnapshot[] | undefined;

  for (let offset = 0; offset < padded.length; offset += BLOCK_SIZE) {
    const xored = new Uint8Array(BLOCK_SIZE);
    for (let j = 0; j < BLOCK_SIZE; j++) {
      xored[j] = padded[offset + j] ^ prevBlock[j];
    }

    let encBlock: Uint8Array;
    if (offset === 0 && options?.includeTrace) {
      const traced = encryptBlockWithTrace(xored, key32);
      encBlock = traced.ciphertext;
      firstBlockTrace = traced.trace;
    } else {
      encBlock = encryptBlock(xored, roundKeys);
    }

    ciphertext.set(encBlock, offset);
    prevBlock = encBlock;
  }

  return { iv, ciphertext, firstBlockTrace };
}

/** Dekripsi data byte dengan AES-256 mode CBC + validasi ketat PKCS#7. */
export function decryptAes256Cbc(
  ciphertext: Uint8Array,
  key32: Uint8Array,
  iv: Uint8Array
): Uint8Array {
  if (iv.length !== BLOCK_SIZE) {
    throw new Error(`IV AES-256-CBC harus tepat 16 byte, diterima ${iv.length} byte.`);
  }
  if (ciphertext.length === 0 || ciphertext.length % BLOCK_SIZE !== 0) {
    throw new Error('Ciphertext tidak valid (panjang harus kelipatan 16 byte).');
  }

  const roundKeys = keyExpansion(key32);
  const decryptedPadded = new Uint8Array(ciphertext.length);
  let prevBlock = iv;

  for (let offset = 0; offset < ciphertext.length; offset += BLOCK_SIZE) {
    const ctBlock = ciphertext.subarray(offset, offset + BLOCK_SIZE);
    const decBlock = decryptBlock(ctBlock, roundKeys);
    for (let j = 0; j < BLOCK_SIZE; j++) {
      decryptedPadded[offset + j] = decBlock[j] ^ prevBlock[j];
    }
    prevBlock = ctBlock;
  }

  return pkcs7Unpad(decryptedPadded, BLOCK_SIZE);
}
