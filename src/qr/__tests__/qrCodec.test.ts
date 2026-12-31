import { inflateSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { encryptToQrPayload } from '../../crypto/payload';
import { decodeQrFromImageData, generateQrDataUrl } from '../qrCodec';

/** Minimal PNG (RGB/RGBA/Grayscale/Palette, 8-bit) decoder for testing real PNG output with jsQR. */
function decodePngToRgba(dataUrl: string): { data: Uint8ClampedArray; width: number; height: number } {
  const b64 = dataUrl.replace(/^data:image\/png;base64,/, '');
  const buf = Buffer.from(b64, 'base64');
  let offset = 8; // skip PNG signature
  let width = 0;
  let height = 0;
  let colorType = 0;
  let palette: Uint8Array | null = null;
  const idatChunks: Buffer[] = [];

  while (offset < buf.length) {
    const len = buf.readUInt32BE(offset);
    const type = buf.subarray(offset + 4, offset + 8).toString('ascii');
    const chunk = buf.subarray(offset + 8, offset + 8 + len);
    if (type === 'IHDR') {
      width = chunk.readUInt32BE(0);
      height = chunk.readUInt32BE(4);
      colorType = chunk[9];
    } else if (type === 'PLTE') {
      palette = new Uint8Array(chunk);
    } else if (type === 'IDAT') {
      idatChunks.push(chunk);
    } else if (type === 'IEND') {
      break;
    }
    offset += 12 + len;
  }

  const raw = inflateSync(Buffer.concat(idatChunks));
  const bpp = colorType === 6 ? 4 : colorType === 2 ? 3 : 1;
  const stride = width * bpp;
  const recon = new Uint8Array(height * stride);

  for (let y = 0; y < height; y++) {
    const filter = raw[y * (stride + 1)];
    const rowStart = y * (stride + 1) + 1;
    const outStart = y * stride;
    for (let x = 0; x < stride; x++) {
      const val = raw[rowStart + x];
      const a = x >= bpp ? recon[outStart + x - bpp] : 0;
      const b = y > 0 ? recon[outStart - stride + x] : 0;
      const c = x >= bpp && y > 0 ? recon[outStart - stride + x - bpp] : 0;
      let p = 0;
      if (filter === 0) p = val;
      else if (filter === 1) p = (val + a) & 0xff;
      else if (filter === 2) p = (val + b) & 0xff;
      else if (filter === 3) p = (val + ((a + b) >> 1)) & 0xff;
      else {
        const pa = Math.abs(b - c);
        const pb = Math.abs(a - c);
        const pc = Math.abs(a + b - 2 * c);
        const pr = pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
        p = (val + pr) & 0xff;
      }
      recon[outStart + x] = p;
    }
  }

  const rgba = new Uint8ClampedArray(width * height * 4);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const dst = (y * width + x) * 4;
      const src = y * stride + x * bpp;
      if (colorType === 6) {
        rgba[dst] = recon[src];
        rgba[dst + 1] = recon[src + 1];
        rgba[dst + 2] = recon[src + 2];
        rgba[dst + 3] = recon[src + 3];
      } else if (colorType === 2) {
        rgba[dst] = recon[src];
        rgba[dst + 1] = recon[src + 1];
        rgba[dst + 2] = recon[src + 2];
        rgba[dst + 3] = 255;
      } else if (colorType === 3 && palette) {
        const idx = recon[src] * 3;
        rgba[dst] = palette[idx];
        rgba[dst + 1] = palette[idx + 1];
        rgba[dst + 2] = palette[idx + 2];
        rgba[dst + 3] = 255;
      } else {
        rgba[dst] = recon[src];
        rgba[dst + 1] = recon[src];
        rgba[dst + 2] = recon[src];
        rgba[dst + 3] = 255;
      }
    }
  }
  return { data: rgba, width, height };
}

describe('Offline QR Codec', () => {
  it('generates a PNG data URL for an SQR1 payload', async () => {
    const dataUrl = await generateQrDataUrl('SQR1:dGVzdHBheWxvYWQxMjM0NTY3ODkwMTIzNDU2');
    expect(dataUrl.startsWith('data:image/png;base64,')).toBe(true);
    expect(dataUrl.length).toBeGreaterThan(100);
  });

  it('round-trips dense 1500-byte encrypted SQR1 payloads through PNG -> jsQR decode', async () => {
    const denseText = 'KRIPTOGRAFI-AES256-QR-'.repeat(70).slice(0, 1500);
    const enc = encryptToQrPayload(denseText, 'KunciDense1500!', 'passphrase');
    const dataUrl = await generateQrDataUrl(enc.payload, { width: 320, margin: 4 });
    const img = decodePngToRgba(dataUrl);
    const decoded = decodeQrFromImageData(img);
    expect(decoded).toBe(enc.payload);
  });

  it('returns null when decoding blank white image data', () => {
    const width = 64;
    const height = 64;
    const blank = new Uint8ClampedArray(width * height * 4).fill(255);
    expect(decodeQrFromImageData({ data: blank, width, height })).toBeNull();
  });
});
