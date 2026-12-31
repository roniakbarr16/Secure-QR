import QRCode from 'qrcode';
import jsQR from 'jsqr';

export async function generateQrDataUrl(
  text: string,
  options?: { width?: number; margin?: number }
): Promise<string> {
  const margin = Math.max(4, options?.margin ?? 4);
  const minTargetWidth = options?.width ?? 320;

  try {
    const qr = QRCode.create(text, { errorCorrectionLevel: 'M' });
    const totalModules = qr.modules.size + margin * 2;
    // Gunakan skala integer (>= 4 px/modul) agar modul QR selalu tajam dan terbaca 100% oleh jsQR
    const scale = Math.max(4, Math.ceil(minTargetWidth / totalModules));

    return await QRCode.toDataURL(text, {
      errorCorrectionLevel: 'M',
      margin,
      scale,
      color: {
        dark: '#000000',
        light: '#ffffff',
      },
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : '';
    if (/too big/i.test(msg)) {
      throw new Error(
        'Ukuran payload terenkripsi melebihi kapasitas maksimal QR Code (Version 40-M). Persingkat plaintext agar ≤ 1.500 byte UTF-8.'
      );
    }
    throw err;
  }
}

export function decodeQrFromImageData(imageData: {
  data: Uint8ClampedArray;
  width: number;
  height: number;
}): string | null {
  const result = jsQR(imageData.data, imageData.width, imageData.height, {
    inversionAttempts: 'attemptBoth',
  });
  return result ? result.data : null;
}

export async function decodeQrFromImageFile(file: File): Promise<string | null> {
  const objectUrl = URL.createObjectURL(file);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error('Gagal memuat file gambar QR Code.'));
      el.src = objectUrl;
    });

    const canvas = document.createElement('canvas');
    canvas.width = img.naturalWidth || img.width;
    canvas.height = img.naturalHeight || img.height;
    const ctx = canvas.getContext('2d');
    if (!ctx) {
      throw new Error('Canvas 2D tidak tersedia di browser ini.');
    }
    ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
    const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
    return decodeQrFromImageData(imageData);
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}
