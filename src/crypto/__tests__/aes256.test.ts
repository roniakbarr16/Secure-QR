import { describe, expect, it } from 'vitest';
import {
  decryptAes256Cbc,
  decryptBlock,
  encryptAes256Cbc,
  encryptBlock,
  encryptBlockWithTrace,
  keyExpansion,
  pkcs7Pad,
  pkcs7Unpad,
} from '../aes256';
import { bytesToHex, hexToBytes } from '../keyUtils';

const NIST_KEY_HEX = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';
const NIST_PT_HEX = '00112233445566778899aabbccddeeff';
const NIST_CT_HEX = '8ea2b7ca516745bfeafc49904b496089';

describe('Manual AES-256 Block Cipher (NIST FIPS 197 Appendix C.3)', () => {
  it('expands 32-byte key into 240 bytes (15 round keys)', () => {
    const rk = keyExpansion(hexToBytes(NIST_KEY_HEX));
    expect(rk.length).toBe(240);
  });

  it('encrypts NIST FIPS 197 Appendix C.3 test vector exactly', () => {
    const rk = keyExpansion(hexToBytes(NIST_KEY_HEX));
    const ct = encryptBlock(hexToBytes(NIST_PT_HEX), rk);
    expect(bytesToHex(ct)).toBe(NIST_CT_HEX);
  });

  it('decrypts NIST FIPS 197 Appendix C.3 test vector exactly', () => {
    const rk = keyExpansion(hexToBytes(NIST_KEY_HEX));
    const pt = decryptBlock(hexToBytes(NIST_CT_HEX), rk);
    expect(bytesToHex(pt)).toBe(NIST_PT_HEX);
  });

  it('captures 16 round trace snapshots with 4x4 matrices matching final ciphertext', () => {
    const { ciphertext, trace } = encryptBlockWithTrace(
      hexToBytes(NIST_PT_HEX),
      hexToBytes(NIST_KEY_HEX)
    );
    expect(bytesToHex(ciphertext)).toBe(NIST_CT_HEX);
    expect(trace.length).toBe(16);
    expect(trace[0].stateHex).toBe(NIST_PT_HEX);
    expect(trace[15].stateHex).toBe(NIST_CT_HEX);
    for (const snap of trace) {
      expect(snap.matrix.length).toBe(4);
      for (const row of snap.matrix) {
        expect(row.length).toBe(4);
      }
    }
  });
});

describe('PKCS#7 Padding (Block Boundary Coverage)', () => {
  it('pads and unpads lengths 0, 15, 16, 17, and 32 losslessly', () => {
    for (const len of [0, 15, 16, 17, 32]) {
      const data = new Uint8Array(len);
      for (let i = 0; i < len; i++) data[i] = (i * 7 + 1) & 0xff;
      const padded = pkcs7Pad(data);
      expect(padded.length % 16).toBe(0);
      expect(padded.length).toBe(len === 16 ? 32 : len === 32 ? 48 : len === 0 ? 16 : Math.ceil(len / 16) * 16);
      const unpadded = pkcs7Unpad(padded);
      expect(bytesToHex(unpadded)).toBe(bytesToHex(data));
    }
  });

  it('appends full 16-byte 0x10 block for exact 16-byte input', () => {
    const input = new Uint8Array(16).fill(0x41);
    const padded = pkcs7Pad(input);
    expect(padded.length).toBe(32);
    expect(Array.from(padded.slice(16))).toEqual(new Array(16).fill(0x10));
  });

  it('rejects malformed PKCS#7 padding values', () => {
    const zeroPad = new Uint8Array(16).fill(0x00);
    expect(() => pkcs7Unpad(zeroPad)).toThrow(/padding/i);

    const outOfRange = new Uint8Array(16).fill(0x11);
    expect(() => pkcs7Unpad(outOfRange)).toThrow(/padding/i);

    const mismatched = new Uint8Array(16).fill(0x41);
    mismatched[14] = 0x01;
    mismatched[15] = 0x02;
    expect(() => pkcs7Unpad(mismatched)).toThrow(/padding/i);
  });
});

describe('AES-256-CBC Mode', () => {
  it('round-trips UTF-8 Indonesian and emoji plaintext cleanly', () => {
    const key = hexToBytes(NIST_KEY_HEX);
    const message = 'Tiket VIP — Roni 🔐 | Mata Kuliah Kriptografi Semester 5';
    const ptBytes = new TextEncoder().encode(message);

    const enc = encryptAes256Cbc(ptBytes, key, { includeTrace: true });
    expect(enc.iv.length).toBe(16);
    expect(enc.ciphertext.length % 16).toBe(0);
    expect(enc.firstBlockTrace?.length).toBe(16);

    const dec = decryptAes256Cbc(enc.ciphertext, key, enc.iv);
    expect(new TextDecoder('utf-8', { fatal: true }).decode(dec)).toBe(message);
  });

  it('produces identical ciphertext with fixed IV and distinct ciphertexts with random IVs', () => {
    const key = hexToBytes(NIST_KEY_HEX);
    const pt = new TextEncoder().encode('Pesan uji deterministik');
    const fixedIv = hexToBytes('00112233445566778899aabbccddeeff');

    const det1 = encryptAes256Cbc(pt, key, { iv: fixedIv });
    const det2 = encryptAes256Cbc(pt, key, { iv: fixedIv });
    expect(bytesToHex(det1.ciphertext)).toBe(bytesToHex(det2.ciphertext));

    const rand1 = encryptAes256Cbc(pt, key);
    const rand2 = encryptAes256Cbc(pt, key);
    expect(bytesToHex(rand1.iv)).not.toBe(bytesToHex(rand2.iv));
    expect(bytesToHex(rand1.ciphertext)).not.toBe(bytesToHex(rand2.ciphertext));
  });

  it('rejects decryption with a 1-bit wrong 256-bit key', () => {
    const key = hexToBytes(NIST_KEY_HEX);
    const wrongKey = new Uint8Array(key);
    wrongKey[31] ^= 0x01;

    const pt = new TextEncoder().encode('Data rahasia UAS Kriptografi 2026');
    const enc = encryptAes256Cbc(pt, key, {
      iv: hexToBytes('0f0e0d0c0b0a09080706050403020100'),
    });

    expect(() => decryptAes256Cbc(enc.ciphertext, wrongKey, enc.iv)).toThrow(/padding|kunci/i);
  });
});
