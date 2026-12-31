import { Lock, Moon, Shield, Sun, Unlock } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import DecryptTab from './components/DecryptTab';
import EncryptTab from './components/EncryptTab';

type TabId = 'encrypt' | 'decrypt';
type Theme = 'light' | 'dark';

export interface GeneratedQrArtifact {
  payload: string;
  dataUrl: string;
}

const THEME_STORAGE_KEY = 'secure-qr-theme';

function getInitialTheme(): Theme {
  try {
    const saved = localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === 'light' || saved === 'dark') {
      return saved;
    }
  } catch {
    // Abaikan jika storage tidak tersedia
  }
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  return 'light';
}

export default function App() {
  const [activeTab, setActiveTab] = useState<TabId>('encrypt');
  const [theme, setTheme] = useState<Theme>(getInitialTheme);
  const [generatedQr, setGeneratedQr] = useState<GeneratedQrArtifact | null>(null);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // Abaikan jika storage tidak tersedia
    }
  }, [theme]);

  const handleQrGenerated = useCallback((qr: GeneratedQrArtifact) => {
    setGeneratedQr(qr);
  }, []);

  const handleSendToDecrypt = useCallback((qr: GeneratedQrArtifact) => {
    setGeneratedQr(qr);
    setActiveTab('decrypt');
  }, []);

  const handleClearGeneratedQr = useCallback(() => {
    setGeneratedQr(null);
  }, []);

  return (
    <div className="app-shell">
      <header className="app-header">
        <div className="header-inner">
          <div className="brand">
            <div className="brand-icon" aria-hidden="true">
              <Shield size={18} />
            </div>
            <div className="brand-text">
              <h1>Secure QR</h1>
              <span className="brand-sub">AES-256</span>
            </div>
          </div>

          <nav className="tab-nav" role="tablist" aria-label="Main Navigation">
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'encrypt'}
              className={`tab-btn ${activeTab === 'encrypt' ? 'active' : ''}`}
              onClick={() => setActiveTab('encrypt')}
            >
              <Lock size={14} />
              Encrypt
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'decrypt'}
              className={`tab-btn ${activeTab === 'decrypt' ? 'active' : ''}`}
              onClick={() => setActiveTab('decrypt')}
            >
              <Unlock size={14} />
              Decrypt
            </button>
          </nav>

          <div className="header-actions">
            <button
              type="button"
              className="btn btn-sm"
              aria-label={theme === 'dark' ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
              onClick={() => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'))}
            >
              {theme === 'dark' ? <Sun size={14} /> : <Moon size={14} />}
              {theme === 'dark' ? 'Light' : 'Dark'}
            </button>
          </div>
        </div>
      </header>

      <main className="main-container">
        {activeTab === 'encrypt' && (
          <EncryptTab
            onQrGenerated={handleQrGenerated}
            onSendToDecrypt={handleSendToDecrypt}
          />
        )}
        {activeTab === 'decrypt' && (
          <DecryptTab
            autoLoadedQr={generatedQr}
            onClearAutoLoadedQr={handleClearGeneratedQr}
          />
        )}
      </main>

      <footer className="app-footer">
        Secure QR · AES-256-CBC Encryption (14 Rounds) · Client-Side Processing
      </footer>
    </div>
  );
}
