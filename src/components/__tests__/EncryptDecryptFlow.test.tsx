import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../../App';
import * as qrCodec from '../../qr/qrCodec';

describe('Light/Dark Theme, Encrypt & Decrypt Flow', () => {
  beforeEach(() => {
    localStorage.clear();
    document.documentElement.removeAttribute('data-theme');
  });

  it('opens directly on Encrypt tab with English headings and no Paste Payload option in Decrypt', async () => {
    const user = userEvent.setup();
    render(<App />);

    expect(screen.queryByRole('tab', { name: /dashboard/i })).not.toBeInTheDocument();
    expect(screen.queryByText(/1-layer manual/i)).not.toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /encrypt/i })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByRole('heading', { level: 2, name: /create secure qr code/i })).toBeInTheDocument();

    await user.click(screen.getByRole('tab', { name: /decrypt/i }));
    expect(screen.getByRole('heading', { level: 2, name: /decrypt secure qr code/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /paste payload/i })).not.toBeInTheDocument();
  });

  it('toggles between Light and Dark themes in English and persists to localStorage', async () => {
    const user = userEvent.setup();
    render(<App />);

    const initialTheme = document.documentElement.dataset.theme;
    expect(initialTheme === 'light' || initialTheme === 'dark').toBe(true);

    const toggleBtn = screen.getByRole('button', { name: /switch to (light|dark) mode/i });
    await user.click(toggleBtn);

    const nextTheme = initialTheme === 'dark' ? 'light' : 'dark';
    expect(document.documentElement.dataset.theme).toBe(nextTheme);
    expect(localStorage.getItem('secure-qr-theme')).toBe(nextTheme);
  });

  it('encrypts plaintext into Secure QR, shows AES-256 trace, and auto-loads QR into Decrypt tab', async () => {
    const user = userEvent.setup();
    render(<App />);

    const plaintextInput = screen.getByLabelText(/plaintext/i);
    const keyInput = screen.getByLabelText(/^key$/i);

    await user.clear(plaintextInput);
    await user.type(plaintextInput, 'Tiket VIP — Roni 🔐');
    await user.clear(keyInput);
    await user.type(keyInput, 'RahasiaUAS2026!');

    await user.click(screen.getByRole('button', { name: /encrypt & generate qr/i }));

    await waitFor(() => {
      expect(screen.getByAltText(/secure qr code/i)).toBeInTheDocument();
    });
    expect(screen.getByText('AES-256-CBC')).toBeInTheDocument();
    expect(screen.getByText('14 Rounds (256-bit)')).toBeInTheDocument();

    // Expand AES-256 round trace inspector
    await user.click(screen.getByRole('button', { name: /open inspector/i }));
    expect(screen.getByText(/Ronde 14 Final/i)).toBeInTheDocument();

    // Switching directly to Decrypt tab auto-loads the encrypted QR & payload from code
    await user.click(screen.getByRole('tab', { name: /decrypt/i }));

    expect(screen.getByAltText(/uploaded qr image preview/i)).toBeInTheDocument();
    expect(screen.getByText(/auto-loaded from encrypt/i)).toBeInTheDocument();
    expect(screen.getByText('Valid SQR1 Format')).toBeInTheDocument();
    expect(screen.getAllByText(/^SQR1:/).length).toBeGreaterThanOrEqual(1);

    const decKeyInput = screen.getByLabelText(/^key$/i);
    await user.type(decKeyInput, 'RahasiaUAS2026!');
    await user.click(screen.getByRole('button', { name: /decrypt message/i }));

    expect(screen.getByText('Tiket VIP — Roni 🔐')).toBeInTheDocument();
  });

  it('shows clear error for wrong key and for ordinary non-SQR1 QR image upload (Review Focus #1)', async () => {
    const user = userEvent.setup();
    const origCreate = URL.createObjectURL;
    const origRevoke = URL.revokeObjectURL;
    URL.createObjectURL = vi.fn().mockReturnValue('blob:mock-ordinary-qr');
    URL.revokeObjectURL = vi.fn();
    const decodeSpy = vi
      .spyOn(qrCodec, 'decodeQrFromImageFile')
      .mockResolvedValue('https://kampus.ac.id');

    try {
      render(<App />);

      await user.type(screen.getByLabelText(/plaintext/i), 'Data Rahasia');
      await user.type(screen.getByLabelText(/^key$/i), 'KunciBenar123');
      await user.click(screen.getByRole('button', { name: /encrypt & generate qr/i }));
      await waitFor(() => expect(screen.getByAltText(/secure qr code/i)).toBeInTheDocument());

      await user.click(screen.getByRole('button', { name: /test in decrypt tab/i }));

      // Try wrong key on auto-loaded Secure QR
      await user.type(screen.getByLabelText(/^key$/i), 'KunciSalah999');
      await user.click(screen.getByRole('button', { name: /decrypt message/i }));
      expect(screen.getByRole('alert')).toHaveTextContent(/gagal|kunci|padding|UTF-8/i);

      // Upload an ordinary non-SQR1 QR image
      const fileInput = screen.getByLabelText(/upload qr code image/i);
      const mockFile = new File(['fake-png'], 'url-biasa.png', { type: 'image/png' });
      await user.upload(fileInput, mockFile);

      await waitFor(() => {
        expect(screen.getByText(/bukan Secure QR terenkripsi/i)).toBeInTheDocument();
      });
    } finally {
      URL.createObjectURL = origCreate;
      URL.revokeObjectURL = origRevoke;
      decodeSpy.mockRestore();
    }
  });

  it('handles denied camera permission gracefully with fallback guidance (Review Focus #5)', async () => {
    const user = userEvent.setup();
    const deniedErr = new Error('Permission denied');
    deniedErr.name = 'NotAllowedError';

    Object.defineProperty(navigator, 'mediaDevices', {
      configurable: true,
      value: {
        getUserMedia: vi.fn().mockRejectedValue(deniedErr),
      },
    });

    render(<App />);
    await user.click(screen.getByRole('tab', { name: /decrypt/i }));
    await user.click(screen.getByRole('button', { name: /live camera/i }));
    await user.click(screen.getByRole('button', { name: /start camera/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(/upload|izin kamera/i);
    });
  });

  it('hides inactive camera video element and stops late-resolving MediaStream on mode switch', async () => {
    const user = userEvent.setup();
    const stopTrack = vi.fn();
    let resolveStream!: (stream: MediaStream) => void;
    const pendingStream = new Promise<MediaStream>((resolve) => {
      resolveStream = resolve;
    });

    Object.defineProperty(navigator, 'mediaDevices', {
      configurable: true,
      value: {
        getUserMedia: vi.fn().mockReturnValue(pendingStream),
      },
    });

    const { container } = render(<App />);
    await user.click(screen.getByRole('tab', { name: /decrypt/i }));
    await user.click(screen.getByRole('button', { name: /live camera/i }));

    const videoEl = container.querySelector('video');
    expect(videoEl).toBeTruthy();
    expect(videoEl?.style.display).toBe('none');

    await user.click(screen.getByRole('button', { name: /start camera/i }));
    await user.click(screen.getByRole('button', { name: /upload image/i }));

    resolveStream({
      getTracks: () => [{ stop: stopTrack }],
    } as unknown as MediaStream);

    await waitFor(() => {
      expect(stopTrack).toHaveBeenCalledTimes(1);
    });
  });

  it('shows uploaded QR image preview and filename inside the upload dropzone', async () => {
    const user = userEvent.setup();
    const origCreate = URL.createObjectURL;
    const origRevoke = URL.revokeObjectURL;
    URL.createObjectURL = vi.fn().mockReturnValue('blob:mock-qr-preview');
    URL.revokeObjectURL = vi.fn();
    const decodeSpy = vi
      .spyOn(qrCodec, 'decodeQrFromImageFile')
      .mockResolvedValue('SQR1:dGVzdHBheWxvYWQxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0');

    try {
      render(<App />);
      await user.click(screen.getByRole('tab', { name: /decrypt/i }));

      const fileInput = screen.getByLabelText(/upload qr code image/i);
      const mockFile = new File(['fake-png-bytes'], 'tiket-rahasia.png', { type: 'image/png' });
      await user.upload(fileInput, mockFile);

      await waitFor(() => {
        const previewImg = screen.getByAltText(/uploaded qr image preview/i);
        expect(previewImg).toBeInTheDocument();
        expect(previewImg).toHaveAttribute('src', 'blob:mock-qr-preview');
      });
      expect(screen.getByText('tiket-rahasia.png')).toBeInTheDocument();

      await user.click(screen.getByRole('button', { name: /remove image/i }));
      expect(screen.queryByAltText(/uploaded qr image preview/i)).not.toBeInTheDocument();
    } finally {
      URL.createObjectURL = origCreate;
      URL.revokeObjectURL = origRevoke;
      decodeSpy.mockRestore();
    }
  });

  it('lists all available video devices and switches to an external camera by deviceId', async () => {
    const user = userEvent.setup();
    const stopTrack = vi.fn();
    const fakeStream = {
      getTracks: () => [{ stop: stopTrack }],
      getVideoTracks: () => [{ getSettings: () => ({ deviceId: 'cam-built-in' }) }],
    } as unknown as MediaStream;

    const getUserMediaMock = vi.fn().mockResolvedValue(fakeStream);
    const enumerateDevicesMock = vi.fn().mockResolvedValue([
      { kind: 'videoinput', deviceId: 'cam-built-in', label: 'Integrated Webcam' },
      { kind: 'videoinput', deviceId: 'cam-usb-2', label: 'External USB Camera' },
    ]);

    Object.defineProperty(navigator, 'mediaDevices', {
      configurable: true,
      value: {
        getUserMedia: getUserMediaMock,
        enumerateDevices: enumerateDevicesMock,
      },
    });

    const playSpy = vi.spyOn(HTMLMediaElement.prototype, 'play').mockResolvedValue(undefined);

    try {
      render(<App />);
      await user.click(screen.getByRole('tab', { name: /decrypt/i }));
      await user.click(screen.getByRole('button', { name: /live camera/i }));

      const select = await screen.findByLabelText(/select camera/i);
      expect(screen.getByRole('option', { name: 'Integrated Webcam' })).toBeInTheDocument();
      expect(screen.getByRole('option', { name: 'External USB Camera' })).toBeInTheDocument();

      await user.selectOptions(select, 'cam-usb-2');
      await user.click(screen.getByRole('button', { name: /start camera/i }));

      await waitFor(() => {
        expect(getUserMediaMock).toHaveBeenCalledWith({
          video: { deviceId: { exact: 'cam-usb-2' } },
          audio: false,
        });
      });
    } finally {
      playSpy.mockRestore();
    }
  });

  it('captures and displays a snapshot preview in the camera box after scanning a QR code', async () => {
    const user = userEvent.setup();
    const stopTrack = vi.fn();
    const fakeStream = {
      getTracks: () => [{ stop: stopTrack }],
      getVideoTracks: () => [{ getSettings: () => ({ deviceId: 'cam-usb-2' }) }],
    } as unknown as MediaStream;

    Object.defineProperty(navigator, 'mediaDevices', {
      configurable: true,
      value: {
        getUserMedia: vi.fn().mockResolvedValue(fakeStream),
        enumerateDevices: vi
          .fn()
          .mockResolvedValue([
            { kind: 'videoinput', deviceId: 'cam-usb-2', label: 'USB 2.0 Camera' },
          ]),
      },
    });

    const playSpy = vi.spyOn(HTMLMediaElement.prototype, 'play').mockResolvedValue(undefined);
    const rafSpy = vi.spyOn(window, 'requestAnimationFrame').mockImplementation((cb) => {
      setTimeout(() => cb(0), 0);
      return 1;
    });
    const getContextSpy = vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue({
      drawImage: vi.fn(),
      getImageData: vi.fn().mockReturnValue({
        data: new Uint8ClampedArray(16),
        width: 2,
        height: 2,
      }),
    } as unknown as CanvasRenderingContext2D);
    const toDataUrlSpy = vi
      .spyOn(HTMLCanvasElement.prototype, 'toDataURL')
      .mockReturnValue('data:image/png;base64,MOCKSNAPSHOT');
    const decodeFrameSpy = vi
      .spyOn(qrCodec, 'decodeQrFromImageData')
      .mockReturnValue('SQR1:dGVzdHBheWxvYWQxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0');

    try {
      const { container } = render(<App />);
      await user.click(screen.getByRole('tab', { name: /decrypt/i }));
      await user.click(screen.getByRole('button', { name: /live camera/i }));

      const video = container.querySelector('video')!;
      Object.defineProperty(video, 'readyState', { value: 4, configurable: true });
      Object.defineProperty(video, 'HAVE_ENOUGH_DATA', { value: 4, configurable: true });
      Object.defineProperty(video, 'videoWidth', { value: 640, configurable: true });
      Object.defineProperty(video, 'videoHeight', { value: 480, configurable: true });

      await user.click(screen.getByRole('button', { name: /start camera/i }));

      await waitFor(() => {
        const snapImg = screen.getByAltText(/captured qr snapshot from live camera/i);
        expect(snapImg).toBeInTheDocument();
        expect(snapImg).toHaveAttribute('src', 'data:image/png;base64,MOCKSNAPSHOT');
      });
      expect(screen.getByText(/qr scanned successfully/i)).toBeInTheDocument();
      expect(screen.getByRole('button', { name: /scan again/i })).toBeInTheDocument();
    } finally {
      playSpy.mockRestore();
      rafSpy.mockRestore();
      getContextSpy.mockRestore();
      toDataUrlSpy.mockRestore();
      decodeFrameSpy.mockRestore();
    }
  });
});
