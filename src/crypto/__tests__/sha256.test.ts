import { describe, expect, it } from 'vitest';
import { sha256, sha256Hex } from '../sha256';
import { bytesToHex, deriveAes256Key, estimateKeyStrength, hexToBytes } from '../keyUtils';

describe('Manual SHA-256 (FIPS 180-4)', () => {
  it('matches NIST FIPS 180-4 vector for empty string', () => {
    expect(sha256Hex('')).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    );
  });

  it('matches NIST FIPS 180-4 vector for "abc"', () => {
    expect(sha256Hex('abc')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    );
  });

  it('matches NIST FIPS 180-4 multi-block 448-bit vector', () => {
    expect(
      sha256Hex('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq')
    ).toBe('248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
  });

  it('returns 32-byte Uint8Array digest for arbitrary byte array', () => {
    const digest = sha256(new Uint8Array([0x00, 0xff, 0x10]));
    expect(digest).toBeInstanceOf(Uint8Array);
    expect(digest.length).toBe(32);
  });
});

describe('Key Utilities & Normalization', () => {
  it('converts between hex and Uint8Array cleanly', () => {
    const hex = '000102030405060708090a0b0c0d0e0f';
    const bytes = hexToBytes(hex);
    expect(bytes.length).toBe(16);
    expect(bytes[0]).toBe(0x00);
    expect(bytes[15]).toBe(0x0f);
    expect(bytesToHex(bytes)).toBe(hex);
  });

  it('derives deterministic 32-byte key from Unicode/emoji passphrase', () => {
    const key1 = deriveAes256Key('RahasiaUAS2026!🔐', 'passphrase');
    const key2 = deriveAes256Key('RahasiaUAS2026!🔐', 'passphrase');
    expect(key1.length).toBe(32);
    expect(bytesToHex(key1)).toBe(bytesToHex(key2));
  });

  it('rejects empty passphrase', () => {
    expect(() => deriveAes256Key('', 'passphrase')).toThrow(/kunci|passphrase/i);
  });

  it('accepts exact 64-char raw hex key without hashing', () => {
    const rawHex = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';
    const key = deriveAes256Key(rawHex, 'hex');
    expect(key.length).toBe(32);
    expect(bytesToHex(key)).toBe(rawHex);
  });

  it('rejects invalid raw hex key length or non-hex characters', () => {
    expect(() =>
      deriveAes256Key('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e', 'hex')
    ).toThrow(/64/);
    expect(() =>
      deriveAes256Key('zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz', 'hex')
    ).toThrow(/heksadesimal|hex/i);
  });

  it('estimates key strength for weak, medium, and strong inputs', () => {
    expect(estimateKeyStrength('1234', 'passphrase').level).toBe('lemah');
    expect(estimateKeyStrength('rahasia2026', 'passphrase').level).toBe('sedang');
    expect(estimateKeyStrength('Kriptografi#UAS2026!', 'passphrase').level).toBe('kuat');
  });
});
