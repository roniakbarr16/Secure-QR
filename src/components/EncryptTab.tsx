import { AlertCircle, Eye, EyeOff, KeyRound, Lock, QrCode } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { estimateKeyStrength, type KeyMode } from '../crypto/keyUtils';
import {
  encryptToQrPayload,
  estimateQrDensity,
  MAX_PLAINTEXT_CHARS,
  RECOMMENDED_PLAINTEXT_CHARS,
  type EncryptedPayloadResult,
} from '../crypto/payload';
import { generateQrDataUrl } from '../qr/qrCodec';
import type { GeneratedQrArtifact } from '../App';
import AesTraceModal from './AesTraceModal';
import QrCard from './QrCard';

interface EncryptTabProps {
  onQrGenerated: (qr: GeneratedQrArtifact) => void;
  onSendToDecrypt: (qr: GeneratedQrArtifact) => void;
}

const MAX_BYTES_NOTE_THRESHOLD = RECOMMENDED_PLAINTEXT_CHARS;

export default function EncryptTab({ onQrGenerated, onSendToDecrypt }: EncryptTabProps) {
  const [plaintext, setPlaintext] = useState('');
  const [keyMode, setKeyMode] = useState<KeyMode>('passphrase');
  const [keyInput, setKeyInput] = useState('');
  const [showKey, setShowKey] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<EncryptedPayloadResult | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null);
  const [isGenerating, setIsGenerating] = useState(false);

  const plaintextBytes = new TextEncoder().encode(plaintext).length;
  const density = estimateQrDensity(plaintextBytes);
  const keyStrength = estimateKeyStrength(keyInput, keyMode);

  async function handleEncrypt(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setIsGenerating(true);

    try {
      const enc = encryptToQrPayload(plaintext, keyInput, keyMode, { includeTrace: true });
      const dataUrl = await generateQrDataUrl(enc.payload, { width: 320, margin: 4 });
      setResult(enc);
      setQrDataUrl(dataUrl);
      onQrGenerated({ payload: enc.payload, dataUrl });
    } catch (err) {
      setResult(null);
      setQrDataUrl(null);
      setError(err instanceof Error ? err.message : 'Terjadi kesalahan saat mengenkripsi data.');
    } finally {
      setIsGenerating(false);
    }
  }

  const densityLabel = density === 'rendah' ? 'Low' : density === 'sedang' ? 'Medium' : 'High';
  const densityPillClass =
    density === 'rendah'
      ? 'pill pill-success'
      : density === 'sedang'
        ? 'pill pill-warning'
        : 'pill pill-danger';

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h2 className="page-title">Create Secure QR Code</h2>
          <p className="page-subtitle">
            Enkripsi pesan atau data teks menggunakan AES-256-CBC sebelum dikodekan menjadi QR Code
            yang hanya dapat dibuka dengan key yang sesuai.
          </p>
        </div>
      </div>

      <div className="grid-2">
        <form className="card stack" onSubmit={handleEncrypt}>
          <div className="field">
            <div className="row-between">
              <label htmlFor="encrypt-plaintext">Plaintext</label>
              <div className="row" style={{ gap: 8 }}>
                <span className={densityPillClass}>Density: {densityLabel}</span>
                <span
                  className="mono"
                  style={{
                    fontSize: '0.75rem',
                    color:
                      plaintextBytes > MAX_PLAINTEXT_CHARS
                        ? 'var(--danger)'
                        : plaintextBytes > MAX_BYTES_NOTE_THRESHOLD
                          ? 'var(--warning)'
                          : 'var(--text-muted)',
                  }}
                >
                  {plaintextBytes} / {MAX_PLAINTEXT_CHARS} byte
                </span>
              </div>
            </div>
            <textarea
              id="encrypt-plaintext"
              className="textarea"
              rows={6}
              placeholder="Ketik teks atau pesan yang ingin dienkripsi ke Secure QR Code..."
              value={plaintext}
              onChange={(e) => setPlaintext(e.target.value)}
            />
            {plaintextBytes > MAX_BYTES_NOTE_THRESHOLD &&
              plaintextBytes <= MAX_PLAINTEXT_CHARS && (
                <span style={{ fontSize: '0.76rem', color: 'var(--warning)' }}>
                  Di atas {MAX_BYTES_NOTE_THRESHOLD} byte UTF-8 pola QR semakin padat; gunakan
                  Download PNG + Upload Image untuk keandalan maksimal.
                </span>
              )}
          </div>

          <div className="divider" />

          <div className="field">
            <div className="row-between">
              <label htmlFor="encrypt-key">Key</label>
              <div className="segmented" role="group" aria-label="Key Mode">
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
                id="encrypt-key"
                type={showKey ? 'text' : 'password'}
                className={`input ${keyMode === 'hex' ? 'mono' : ''}`}
                placeholder={
                  keyMode === 'passphrase'
                    ? 'Masukkan key (passphrase bebas)...'
                    : 'Masukkan tepat 64 karakter heksadesimal (0-9, a-f)...'
                }
                value={keyInput}
                onChange={(e) => setKeyInput(e.target.value)}
              />
              <button
                type="button"
                className="btn"
                aria-label={showKey ? 'Hide key' : 'Show key'}
                onClick={() => setShowKey((prev) => !prev)}
              >
                {showKey ? <EyeOff size={15} /> : <Eye size={15} />}
              </button>
            </div>

            <div className="stack-sm" style={{ gap: 5, marginTop: 2 }}>
              <div className="strength-track">
                <div
                  className={`strength-fill strength-${keyStrength.level}`}
                  style={{ width: `${keyStrength.score}%` }}
                />
              </div>
              <div className="row-between" style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
                <span className="row" style={{ gap: 4 }}>
                  <KeyRound size={12} />
                  Strength: <strong style={{ color: 'var(--text)' }}>{keyStrength.label}</strong> (~
                  {keyStrength.entropyBits} bit)
                </span>
                <span>
                  {keyMode === 'passphrase'
                    ? 'SHA-256 Key Sizing → 256-bit'
                    : 'Direct 256-bit Raw Key'}
                </span>
              </div>
            </div>
          </div>

          {error && (
            <div className="alert alert-danger" role="alert">
              <AlertCircle size={16} style={{ flexShrink: 0, marginTop: 2 }} />
              <span>{error}</span>
            </div>
          )}

          <button type="submit" className="btn btn-primary btn-lg" disabled={isGenerating}>
            <Lock size={15} />
            {isGenerating ? 'Encrypting & Generating QR...' : 'Encrypt & Generate QR'}
          </button>
        </form>

        <div className="card stack">
          <div>
            <h3 className="card-title">
              <QrCode size={16} />
              QR Output
            </h3>
            <p className="card-desc">
              Scan memakai kamera HP biasa hanya menampilkan ciphertext <code>SQR1:...</code>
            </p>
          </div>

          {result && qrDataUrl ? (
            <>
              <QrCard
                dataUrl={qrDataUrl}
                payload={result.payload}
                onSendToDecrypt={() => onSendToDecrypt({ payload: result.payload, dataUrl: qrDataUrl })}
              />

              <div className="metrics-grid">
                <div className="metric-box">
                  <span className="metric-label">Algorithm</span>
                  <span className="metric-value">AES-256-CBC</span>
                </div>
                <div className="metric-box">
                  <span className="metric-label">Rounds</span>
                  <span className="metric-value">14 Rounds (256-bit)</span>
                </div>
                <div className="metric-box">
                  <span className="metric-label">Data Size</span>
                  <span className="metric-value">
                    {result.plaintextBytes} B → {result.ciphertextBytes} B
                  </span>
                </div>
                <div className="metric-box">
                  <span className="metric-label">Process Time</span>
                  <span className="metric-value">{result.elapsedMs.toFixed(2)} ms</span>
                </div>
              </div>

              <div className="field">
                <label>Random IV (16 Byte · Hex)</label>
                <div className="code-box mono">{result.ivHex}</div>
              </div>

              <div className="field">
                <label>Encrypted Payload (SQR1 · Base64)</label>
                <div className="code-box mono">{result.payload}</div>
              </div>
            </>
          ) : (
            <div className="empty-state">
              <div className="empty-icon">
                <QrCode size={22} />
              </div>
              <p style={{ margin: '0 0 4px', fontWeight: 500, color: 'var(--text)' }}>
                No QR Code Yet
              </p>
              <p style={{ margin: 0, fontSize: '0.82rem' }}>
                Isi plaintext dan key di sebelah kiri, lalu klik{' '}
                <strong>Encrypt &amp; Generate QR</strong>.
              </p>
            </div>
          )}
        </div>
      </div>

      {result?.firstBlockTrace && <AesTraceModal trace={result.firstBlockTrace} />}
    </div>
  );
}
