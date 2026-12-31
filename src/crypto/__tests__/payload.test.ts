import { describe, expect, it } from 'vitest';
import {
  decryptFromQrPayload,
  encryptToQrPayload,
  estimateQrDensity,
  inspectQrPayload,
  MAX_PLAINTEXT_CHARS,
  PAYLOAD_PREFIX,
} from '../payload';

describe('Secure QR Payload Codec (SQR1)', () => {
  it('round-trips UTF-8 Indonesian & emoji plaintext with SQR1 prefix', () => {
    const message = 'Tiket VIP — Roni 🔐 | Gedung A Ruang 302';
    const enc = encryptToQrPayload(message, 'RahasiaUAS2026!', 'passphrase', {
      includeTrace: true,
    });

    expect(enc.payload.startsWith(PAYLOAD_PREFIX)).toBe(true);
    expect(enc.ivHex.length).toBe(32);
    expect(enc.ciphertextBytes % 16).toBe(0);
    expect(enc.firstBlockTrace?.length).toBe(16);

    const inspected = inspectQrPayload(enc.payload);
    expect(inspected.isSecureQr).toBe(true);
    expect(inspected.ivHex).toBe(enc.ivHex);

    const dec = decryptFromQrPayload(enc.payload, 'RahasiaUAS2026!', 'passphrase');
    expect(dec.plaintext).toBe(message);
    expect(dec.ivHex).toBe(enc.ivHex);
  });

  it('rejects empty plaintext and plaintext exceeding 1500 UTF-8 bytes (including multi-byte Unicode)', () => {
    expect(() => encryptToQrPayload('', 'Kunci123', 'passphrase')).toThrow(/kosong/i);
    const tooLongAscii = 'A'.repeat(MAX_PLAINTEXT_CHARS + 1);
    expect(() => encryptToQrPayload(tooLongAscii, 'Kunci123', 'passphrase')).toThrow(/1500|1\.500/);

    // 900 'é' is 900 UTF-16 chars, but 1800 UTF-8 bytes (> 1500 bytes, would overflow QR V40-M)
    const tooLongUtf8 = 'é'.repeat(900);
    expect(() => encryptToQrPayload(tooLongUtf8, 'Kunci123', 'passphrase')).toThrow(/byte/i);
  });

  it('rejects ordinary non-SQR1 QR payload cleanly (Review Focus #1)', () => {
    const url = 'https://kampus.ac.id/verify/12345';
    const inspected = inspectQrPayload(url);
    expect(inspected.isSecureQr).toBe(false);
    expect(inspected.error).toMatch(/SQR1/);

    expect(() => decryptFromQrPayload(url, 'Kunci123', 'passphrase')).toThrow(/SQR1/);
  });

  it('rejects 1-character wrong key and tampered ciphertext byte (Review Focus #4)', () => {
    const enc = encryptToQrPayload(
      'Data Rahasia Mahasiswa: NIM 220101045',
      'KunciRahasia2026',
      'passphrase'
    );

    expect(() =>
      decryptFromQrPayload(enc.payload, 'KunciRahasia2027', 'passphrase')
    ).toThrow(/gagal|kunci|padding|UTF-8/i);

    // Tamper 1 byte inside the raw Base64 ciphertext portion
    const b64 = enc.payload.slice(PAYLOAD_PREFIX.length);
    const raw = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
    raw[raw.length - 1] ^= 0xff;
    let tamperedB64 = '';
    for (let i = 0; i < raw.length; i++) tamperedB64 += String.fromCharCode(raw[i]);
    const tamperedPayload = PAYLOAD_PREFIX + btoa(tamperedB64);

    expect(() =>
      decryptFromQrPayload(tamperedPayload, 'KunciRahasia2026', 'passphrase')
    ).toThrow(/gagal|kunci|padding|UTF-8|dimodifikasi|rusak/i);
  });

  it('rejects malformed Base64 and truncated payload (< 32 bytes)', () => {
    expect(() => decryptFromQrPayload('SQR1:!!!not-base64!!!', 'Kunci', 'passphrase')).toThrow(
      /Base64|format/i
    );
    const shortPayload = 'SQR1:' + btoa('short-data-under-32');
    expect(() => decryptFromQrPayload(shortPayload, 'Kunci', 'passphrase')).toThrow(
      /pendek|tidak valid|minimal/i
    );
  });

  it('estimates QR density tiers accurately', () => {
    expect(estimateQrDensity(120)).toBe('rendah');
    expect(estimateQrDensity(600)).toBe('sedang');
    expect(estimateQrDensity(1200)).toBe('padat');
  });
});
