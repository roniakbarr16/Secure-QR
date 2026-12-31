import { ArrowRight, Download } from 'lucide-react';

interface QrCardProps {
  dataUrl: string;
  caption?: string;
  filename?: string;
  onSendToDecrypt?: () => void;
}

export default function QrCard({
  dataUrl,
  caption = 'Secure QR · AES-256-CBC',
  filename = 'secure-qr-aes256.png',
  onSendToDecrypt,
}: QrCardProps) {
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
        {onSendToDecrypt && (
          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={onSendToDecrypt}
          >
            Test in Decrypt Tab
            <ArrowRight size={14} />
          </button>
        )}
      </div>
    </div>
  );
}
