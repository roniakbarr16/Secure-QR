import {
  AlertCircle,
  Camera,
  CameraOff,
  Check,
  CheckCircle2,
  ClipboardPaste,
  Copy,
  Eye,
  EyeOff,
  RefreshCw,
  ShieldAlert,
  Trash2,
  Unlock,
  Upload,
} from 'lucide-react';
import { useEffect, useRef, useState, type ChangeEvent, type DragEvent, type FormEvent } from 'react';
import type { KeyMode } from '../crypto/keyUtils';
import {
  decryptFromQrPayload,
  inspectQrPayload,
  type DecryptedPayloadResult,
} from '../crypto/payload';
import { decodeQrFromImageData, decodeQrFromImageFile } from '../qr/qrCodec';

type InputSource = 'upload' | 'camera' | 'paste';

interface DecryptTabProps {
  initialPayload: string;
  onConsumeInitialPayload: () => void;
}

export default function DecryptTab({
  initialPayload,
  onConsumeInitialPayload,
}: DecryptTabProps) {
  const [source, setSource] = useState<InputSource>('upload');
  const [rawQrContent, setRawQrContent] = useState('');
  const [keyMode, setKeyMode] = useState<KeyMode>('passphrase');
  const [keyInput, setKeyInput] = useState('');
  const [showKey, setShowKey] = useState(false);

  const [cameraActive, setCameraActive] = useState(false);
  const [facingMode, setFacingMode] = useState<'environment' | 'user'>('environment');
  const [cameras, setCameras] = useState<{ deviceId: string; label: string }[]>([]);
  const [selectedCameraId, setSelectedCameraId] = useState('');
  const [scanError, setScanError] = useState<string | null>(null);
  const [decryptError, setDecryptError] = useState<string | null>(null);
  const [decrypted, setDecrypted] = useState<DecryptedPayloadResult | null>(null);
  const [copied, setCopied] = useState(false);
  const [uploadedPreviewUrl, setUploadedPreviewUrl] = useState<string | null>(null);
  const [uploadedFileName, setUploadedFileName] = useState<string | null>(null);
  const [cameraSnapshotUrl, setCameraSnapshotUrl] = useState<string | null>(null);

  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const rafRef = useRef<number | null>(null);
  const cameraSessionRef = useRef(0);
  const previewUrlRef = useRef<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (initialPayload) {
      setRawQrContent(initialPayload);
      setSource('paste');
      setDecrypted(null);
      setDecryptError(null);
      setScanError(null);
      onConsumeInitialPayload();
    }
  }, [initialPayload, onConsumeInitialPayload]);

  function stopCamera() {
    cameraSessionRef.current += 1;
    if (rafRef.current !== null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((track) => track.stop());
      streamRef.current = null;
    }
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
    setCameraActive(false);
  }

  function clearUploadedPreview() {
    if (previewUrlRef.current) {
      if (typeof URL.revokeObjectURL === 'function') {
        URL.revokeObjectURL(previewUrlRef.current);
      }
      previewUrlRef.current = null;
    }
    setUploadedPreviewUrl(null);
    setUploadedFileName(null);
  }

  useEffect(() => {
    return () => {
      stopCamera();
      if (previewUrlRef.current) {
        if (typeof URL.revokeObjectURL === 'function') {
          URL.revokeObjectURL(previewUrlRef.current);
        }
        previewUrlRef.current = null;
      }
    };
  }, []);

  function scanFrameLoop() {
    const video = videoRef.current;
    const canvas = canvasRef.current;
    if (!video || !canvas || !streamRef.current) return;

    if (video.readyState === video.HAVE_ENOUGH_DATA && video.videoWidth > 0) {
      canvas.width = video.videoWidth;
      canvas.height = video.videoHeight;
      const ctx = canvas.getContext('2d', { willReadFrequently: true });
      if (ctx) {
        ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
        const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const decoded = decodeQrFromImageData(imageData);
        if (decoded) {
          try {
            setCameraSnapshotUrl(canvas.toDataURL('image/png'));
          } catch {
            setCameraSnapshotUrl(null);
          }
          setRawQrContent(decoded);
          setDecrypted(null);
          setDecryptError(null);
          setScanError(null);
          stopCamera();
          return;
        }
      }
    }

    rafRef.current = requestAnimationFrame(scanFrameLoop);
  }

  async function refreshCameraList(activeDeviceId?: string) {
    if (!navigator.mediaDevices || typeof navigator.mediaDevices.enumerateDevices !== 'function') {
      return;
    }
    try {
      const devices = await navigator.mediaDevices.enumerateDevices();
      const videoInputs = devices
        .filter((d) => d.kind === 'videoinput' && d.deviceId)
        .map((d, idx) => ({
          deviceId: d.deviceId,
          label: d.label || `Camera ${idx + 1}`,
        }));
      setCameras(videoInputs);

      if (activeDeviceId && videoInputs.some((c) => c.deviceId === activeDeviceId)) {
        setSelectedCameraId(activeDeviceId);
      } else {
        setSelectedCameraId((prev) => {
          if (prev && videoInputs.some((c) => c.deviceId === prev)) return prev;
          return videoInputs[0]?.deviceId ?? '';
        });
      }
    } catch {
      // Abaikan jika browser menolak enumerasi sebelum izin kamera
    }
  }

  useEffect(() => {
    if (source !== 'camera') return;
    void refreshCameraList();

    const md = navigator.mediaDevices;
    if (md && typeof md.addEventListener === 'function') {
      const onDeviceChange = () => {
        void refreshCameraList();
      };
      md.addEventListener('devicechange', onDeviceChange);
      return () => md.removeEventListener('devicechange', onDeviceChange);
    }
  }, [source]);

  async function startCamera(options?: { deviceId?: string; facing?: 'environment' | 'user' }) {
    setScanError(null);
    setCameraSnapshotUrl(null);
    stopCamera();
    const sessionId = cameraSessionRef.current;

    if (!navigator.mediaDevices || typeof navigator.mediaDevices.getUserMedia !== 'function') {
      setScanError(
        'Akses kamera tidak tersedia di browser ini (pastikan membuka via localhost/HTTPS). Silakan gunakan mode Upload Image atau Paste Payload.'
      );
      return;
    }

    const targetDeviceId = options?.deviceId !== undefined ? options.deviceId : selectedCameraId;
    const targetFacing = options?.facing ?? facingMode;

    const constraints: MediaStreamConstraints = {
      video: targetDeviceId
        ? { deviceId: { exact: targetDeviceId } }
        : { facingMode: { ideal: targetFacing } },
      audio: false,
    };

    try {
      let stream: MediaStream;
      try {
        stream = await navigator.mediaDevices.getUserMedia(constraints);
      } catch (firstErr) {
        if (
          targetDeviceId &&
          firstErr instanceof Error &&
          (firstErr.name === 'OverconstrainedError' || firstErr.name === 'NotFoundError')
        ) {
          stream = await navigator.mediaDevices.getUserMedia({ video: true, audio: false });
        } else {
          throw firstErr;
        }
      }

      if (sessionId !== cameraSessionRef.current) {
        stream.getTracks().forEach((track) => track.stop());
        return;
      }

      streamRef.current = stream;
      setCameraActive(true);

      const activeTrack =
        typeof stream.getVideoTracks === 'function' ? stream.getVideoTracks()[0] : undefined;
      const activeSettingsId =
        activeTrack && typeof activeTrack.getSettings === 'function'
          ? activeTrack.getSettings().deviceId
          : undefined;
      void refreshCameraList(activeSettingsId || targetDeviceId);

      if (videoRef.current) {
        videoRef.current.srcObject = stream;
        await videoRef.current.play();
      }

      if (sessionId !== cameraSessionRef.current) {
        stream.getTracks().forEach((track) => track.stop());
        return;
      }

      rafRef.current = requestAnimationFrame(scanFrameLoop);
    } catch (err) {
      if (sessionId !== cameraSessionRef.current) {
        return;
      }
      stopCamera();
      const errName = err instanceof Error ? err.name : '';
      if (errName === 'NotAllowedError' || errName === 'PermissionDeniedError') {
        setScanError(
          'Izin kamera ditolak oleh browser. Izinkan akses kamera atau gunakan mode cadangan Upload Image / Paste Payload.'
        );
      } else if (errName === 'NotFoundError' || errName === 'DevicesNotFoundError') {
        setScanError(
          'Kamera tidak ditemukan pada perangkat ini. Silakan gunakan mode Upload Image atau Paste Payload.'
        );
      } else {
        setScanError(
          'Kamera tidak dapat dimulai saat ini. Gunakan mode Upload Image atau Paste Payload sebagai alternatif.'
        );
      }
    }
  }

  function handleCycleCamera() {
    if (cameras.length > 1) {
      const currentIdx = cameras.findIndex((c) => c.deviceId === selectedCameraId);
      const nextCam = cameras[(currentIdx + 1) % cameras.length];
      setSelectedCameraId(nextCam.deviceId);
      void startCamera({ deviceId: nextCam.deviceId });
      return;
    }
    const nextFacing = facingMode === 'environment' ? 'user' : 'environment';
    setFacingMode(nextFacing);
    void startCamera({ deviceId: '', facing: nextFacing });
  }

  async function processUploadedFile(file: File) {
    setScanError(null);
    setDecryptError(null);
    setDecrypted(null);

    if (previewUrlRef.current) {
      URL.revokeObjectURL(previewUrlRef.current);
    }
    const nextPreviewUrl = URL.createObjectURL(file);
    previewUrlRef.current = nextPreviewUrl;
    setUploadedPreviewUrl(nextPreviewUrl);
    setUploadedFileName(file.name);

    try {
      const decoded = await decodeQrFromImageFile(file);
      if (!decoded) {
        setRawQrContent('');
        setScanError(
          'QR Code tidak terdeteksi pada gambar tersebut. Pastikan gambar jelas, tidak terpotong, dan memiliki kontras yang baik.'
        );
        return;
      }
      setRawQrContent(decoded);
    } catch (err) {
      setRawQrContent('');
      setScanError(err instanceof Error ? err.message : 'Gagal membaca file gambar QR.');
    }
  }

  function handleFileChange(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (file) {
      void processUploadedFile(file);
    }
    e.target.value = '';
  }

  function handleDrop(e: DragEvent<HTMLDivElement>) {
    e.preventDefault();
    const file = e.dataTransfer.files?.[0];
    if (file) {
      void processUploadedFile(file);
    }
  }

  function handleDecrypt(e: FormEvent) {
    e.preventDefault();
    setDecryptError(null);
    setDecrypted(null);

    try {
      const res = decryptFromQrPayload(rawQrContent, keyInput, keyMode);
      setDecrypted(res);
    } catch (err) {
      setDecryptError(
        err instanceof Error
          ? err.message
          : 'Dekripsi gagal: key salah atau payload QR rusak/dimodifikasi.'
      );
    }
  }

  async function handleCopyPlaintext() {
    if (!decrypted) return;
    try {
      await navigator.clipboard.writeText(decrypted.plaintext);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  }

  const inspection = rawQrContent.trim() ? inspectQrPayload(rawQrContent) : null;

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h2 className="page-title">Decrypt Secure QR Code</h2>
          <p className="page-subtitle">
            Pindai QR melalui upload gambar, kamera live, atau tempel payload mentah untuk melihat
            ciphertext dan mendekripsi pesan asli secara offline.
          </p>
        </div>
      </div>

      <div className="grid-2">
        <div className="card stack">
          <div className="row-between">
            <h3 className="card-title">
              <Camera size={16} />
              QR Code Source
            </h3>
            <div className="segmented" role="group" aria-label="QR Code Source">
              <button
                type="button"
                className={source === 'upload' ? 'active' : ''}
                onClick={() => {
                  stopCamera();
                  setSource('upload');
                  setScanError(null);
                }}
              >
                <Upload size={13} />
                Upload Image
              </button>
              <button
                type="button"
                className={source === 'camera' ? 'active' : ''}
                onClick={() => {
                  setSource('camera');
                  setScanError(null);
                }}
              >
                <Camera size={13} />
                Live Camera
              </button>
              <button
                type="button"
                className={source === 'paste' ? 'active' : ''}
                onClick={() => {
                  stopCamera();
                  setSource('paste');
                  setScanError(null);
                }}
              >
                <ClipboardPaste size={13} />
                Paste Payload
              </button>
            </div>
          </div>

          {source === 'upload' && (
            <div
              className={`dropzone ${uploadedPreviewUrl ? 'dropzone-preview' : ''}`}
              onDragOver={(e) => e.preventDefault()}
              onDrop={handleDrop}
              onClick={uploadedPreviewUrl ? undefined : () => fileInputRef.current?.click()}
              role={uploadedPreviewUrl ? undefined : 'button'}
              tabIndex={uploadedPreviewUrl ? undefined : 0}
              onKeyDown={
                uploadedPreviewUrl
                  ? undefined
                  : (e) => {
                      if (e.key === 'Enter' || e.key === ' ') fileInputRef.current?.click();
                    }
              }
            >
              {uploadedPreviewUrl ? (
                <div className="upload-preview-body">
                  <div className="upload-preview-frame">
                    <img src={uploadedPreviewUrl} alt="Uploaded QR image preview" />
                  </div>
                  <div className="upload-preview-meta">
                    <span className="mono" style={{ fontSize: '0.8rem', fontWeight: 600 }}>
                      {uploadedFileName}
                    </span>
                    <span className={`pill ${scanError ? 'pill-warning' : 'pill-success'}`}>
                      {scanError ? 'QR Not Detected' : 'Image Uploaded & Scanned'}
                    </span>
                  </div>
                  <div className="row" style={{ justifyContent: 'center' }}>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={(e) => {
                        e.stopPropagation();
                        fileInputRef.current?.click();
                      }}
                    >
                      <Upload size={13} />
                      Replace Image
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={(e) => {
                        e.stopPropagation();
                        clearUploadedPreview();
                        setRawQrContent('');
                        setScanError(null);
                        setDecryptError(null);
                        setDecrypted(null);
                      }}
                    >
                      <Trash2 size={13} />
                      Remove Image
                    </button>
                  </div>
                </div>
              ) : (
                <>
                  <div className="dropzone-icon">
                    <Upload size={20} />
                  </div>
                  <p style={{ margin: '0 0 4px', fontWeight: 500 }}>
                    Click or drag QR Code image (PNG, JPG, WebP)
                  </p>
                  <p style={{ margin: 0, fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                    Dekode dijalankan 100% lokal di browser tanpa mengunggah gambar ke server.
                  </p>
                </>
              )}
              <input
                ref={fileInputRef}
                type="file"
                accept="image/png,image/jpeg,image/webp"
                onChange={handleFileChange}
                style={{ display: 'none' }}
                aria-label="Upload QR Code image"
              />
            </div>
          )}

          {source === 'camera' && (
            <div className="stack-sm">
              {cameras.length > 0 && (
                <div className="field">
                  <label htmlFor="camera-device-select">Select Camera</label>
                  <select
                    id="camera-device-select"
                    className="select"
                    value={selectedCameraId}
                    onChange={(e) => {
                      const nextId = e.target.value;
                      setSelectedCameraId(nextId);
                      if (cameraActive) {
                        void startCamera({ deviceId: nextId });
                      }
                    }}
                  >
                    {cameras.map((cam) => (
                      <option key={cam.deviceId} value={cam.deviceId}>
                        {cam.label}
                      </option>
                    ))}
                  </select>
                </div>
              )}

              <div className="camera-box">
                <video
                  ref={videoRef}
                  playsInline
                  muted
                  style={{ display: cameraActive ? 'block' : 'none' }}
                />
                {cameraActive ? (
                  <div className="camera-reticle" />
                ) : cameraSnapshotUrl ? (
                  <>
                    <img
                      src={cameraSnapshotUrl}
                      alt="Captured QR snapshot from live camera"
                      className="camera-snapshot-img"
                    />
                    <span className="camera-snapshot-badge pill pill-success">
                      <CheckCircle2 size={13} />
                      QR Scanned Successfully
                    </span>
                  </>
                ) : (
                  <div style={{ textAlign: 'center', color: '#a1a1aa', padding: 24 }}>
                    <CameraOff size={28} style={{ marginBottom: 8, opacity: 0.7 }} />
                    <p style={{ margin: 0, fontSize: '0.84rem' }}>
                      Klik <strong style={{ color: '#fafafa' }}>Start Camera</strong> lalu arahkan
                      QR Code ke area pemindai.
                    </p>
                  </div>
                )}
              </div>
              <canvas ref={canvasRef} style={{ display: 'none' }} />

              <div className="row">
                {!cameraActive ? (
                  <>
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      onClick={() => void startCamera()}
                    >
                      <Camera size={14} />
                      {cameraSnapshotUrl ? 'Scan Again' : 'Start Camera'}
                    </button>
                    {cameraSnapshotUrl && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => {
                          setCameraSnapshotUrl(null);
                          setRawQrContent('');
                          setScanError(null);
                          setDecryptError(null);
                          setDecrypted(null);
                        }}
                      >
                        <Trash2 size={13} />
                        Clear Snapshot
                      </button>
                    )}
                  </>
                ) : (
                  <>
                    <button type="button" className="btn btn-sm" onClick={stopCamera}>
                      <CameraOff size={14} />
                      Stop Camera
                    </button>
                    <button type="button" className="btn btn-sm" onClick={handleCycleCamera}>
                      <RefreshCw size={14} />
                      Switch Camera
                    </button>
                  </>
                )}
              </div>
            </div>
          )}

          {source === 'paste' && (
            <div className="field">
              <label htmlFor="paste-payload-input">Encrypted QR Payload (SQR1:...)</label>
              <textarea
                id="paste-payload-input"
                className="textarea mono"
                placeholder="Tempelkan payload SQR1:... hasil enkripsi atau hasil scan mentah di sini..."
                value={rawQrContent}
                onChange={(e) => {
                  setRawQrContent(e.target.value);
                  setDecrypted(null);
                  setDecryptError(null);
                }}
              />
            </div>
          )}

          {scanError && (
            <div className="alert alert-warning" role="alert">
              <AlertCircle size={16} style={{ flexShrink: 0, marginTop: 2 }} />
              <span>{scanError}</span>
            </div>
          )}

          {rawQrContent.trim() && (
            <div className="stack-sm">
              <div className="divider" />
              <div className="row-between">
                <span style={{ fontSize: '0.8rem', fontWeight: 600 }}>
                  Raw QR Content (Ciphertext)
                </span>
                {inspection?.isSecureQr ? (
                  <span className="pill pill-success">Valid SQR1 Format</span>
                ) : (
                  <span className="pill pill-danger">Not a Secure QR</span>
                )}
              </div>

              <div className="code-box mono">{rawQrContent}</div>

              {inspection && !inspection.isSecureQr && (
                <div className="alert alert-warning" role="status">
                  <ShieldAlert size={16} style={{ flexShrink: 0, marginTop: 2 }} />
                  <span>{inspection.error}</span>
                </div>
              )}

              {inspection?.isSecureQr && (
                <div className="metrics-grid">
                  <div className="metric-box">
                    <span className="metric-label">Detected IV (Hex)</span>
                    <span className="metric-value mono" style={{ fontSize: '0.73rem' }}>
                      {inspection.ivHex}
                    </span>
                  </div>
                  <div className="metric-box">
                    <span className="metric-label">Ciphertext Size</span>
                    <span className="metric-value">{inspection.ciphertextBytes} byte</span>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        <form className="card stack" onSubmit={handleDecrypt}>
          <div>
            <h3 className="card-title">
              <Unlock size={16} />
              Decrypt Message (AES-256-CBC)
            </h3>
            <p className="card-desc">
              Masukkan key yang sama seperti saat enkripsi untuk mendekripsi payload.
            </p>
          </div>

          <div className="field">
            <div className="row-between">
              <label htmlFor="decrypt-key">Key</label>
              <div className="segmented" role="group" aria-label="Decrypt Key Mode">
                <button
                  type="button"
                  className={keyMode === 'passphrase' ? 'active' : ''}
                  onClick={() => setKeyMode('passphrase')}
                >
                  Passphrase
                </button>
                <button
                  type="button"
                  className={keyMode === 'hex' ? 'active' : ''}
                  onClick={() => setKeyMode('hex')}
                >
                  Raw Hex (64)
                </button>
              </div>
            </div>

            <div className="input-with-btn">
              <input
                id="decrypt-key"
                type={showKey ? 'text' : 'password'}
                className={`input ${keyMode === 'hex' ? 'mono' : ''}`}
                placeholder={
                  keyMode === 'passphrase'
                    ? 'Masukkan key...'
                    : 'Masukkan key Raw Hex 64 karakter...'
                }
                value={keyInput}
                onChange={(e) => setKeyInput(e.target.value)}
              />
              <button
                type="button"
                className="btn"
                aria-label={showKey ? 'Hide decrypt key' : 'Show decrypt key'}
                onClick={() => setShowKey((prev) => !prev)}
              >
                {showKey ? <EyeOff size={15} /> : <Eye size={15} />}
              </button>
            </div>
          </div>

          <button
            type="submit"
            className="btn btn-primary btn-lg"
            disabled={!rawQrContent.trim() || !keyInput}
          >
            <Unlock size={15} />
            Decrypt Message
          </button>

          {decryptError && (
            <div className="alert alert-danger" role="alert">
              <AlertCircle size={16} style={{ flexShrink: 0, marginTop: 2 }} />
              <span>{decryptError}</span>
            </div>
          )}

          {decrypted && (
            <div className="stack-sm">
              <div className="alert alert-success">
                <CheckCircle2 size={16} style={{ flexShrink: 0, marginTop: 2 }} />
                <span>
                  Dekripsi berhasil dalam <strong>{decrypted.elapsedMs.toFixed(2)} ms</strong> —
                  validasi format padding PKCS#7 &amp; UTF-8 terpenuhi.
                </span>
              </div>

              <div className="field">
                <div className="row-between">
                  <label>Decrypted Plaintext</label>
                  <button type="button" className="btn btn-sm" onClick={handleCopyPlaintext}>
                    {copied ? <Check size={13} /> : <Copy size={13} />}
                    {copied ? 'Copied' : 'Copy Plaintext'}
                  </button>
                </div>
                <div
                  className="code-box"
                  style={{
                    fontSize: '0.92rem',
                    whiteSpace: 'pre-wrap',
                    maxHeight: 260,
                    fontFamily: 'inherit',
                  }}
                >
                  {decrypted.plaintext}
                </div>
              </div>
            </div>
          )}
        </form>
      </div>
    </div>
  );
}
