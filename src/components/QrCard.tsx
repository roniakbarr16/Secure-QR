import { ArrowRight, Check, Copy, Download } from 'lucide-react';
import { useState } from 'react';

interface QrCardProps {
  dataUrl: string;
  payload: string;
  caption?: string;
  filename?: string;
  onSendToDecrypt?: (payload: string) => void;
}

export default function QrCard({
  dataUrl,
  payload,
  caption = 'Secure QR · AES-256-CBC',
  filename = 'secure-qr-aes256.png',
  onSendToDecrypt,
}: QrCardProps) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(payload);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  }

  function handleDownload() {
    const a = document.createElement('a');
    a.href = dataUrl;
    a.download = filename;
    a.click();
  }

  return (
    <div className="qr-stage">
      <div className="qr-frame">
        <img src={dataUrl} alt="Encrypted Secure QR Code AES-256" />
        <span className="qr-frame-caption">{caption}</span>
      </div>

      <div className="row" style={{ justifyContent: 'center' }}>
        <button type="button" className="btn btn-sm" onClick={handleDownload}>
          <Download size={14} />
          Download PNG
        </button>
        <button type="button" className="btn btn-sm" onClick={handleCopy}>
          {copied ? <Check size={14} /> : <Copy size={14} />}
          {copied ? 'Payload Copied' : 'Copy Payload'}
        </button>
        {onSendToDecrypt && (
          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={() => onSendToDecrypt(payload)}
          >
            Test in Decrypt Tab
            <ArrowRight size={14} />
          </button>
        )}
      </div>
    </div>
  );
}
