import { ChevronDown, ChevronUp, Layers } from 'lucide-react';
import { useState } from 'react';
import type { AesRoundSnapshot } from '../crypto/aes256';

interface AesTraceModalProps {
  trace: AesRoundSnapshot[];
}

export default function AesTraceModal({ trace }: AesTraceModalProps) {
  const [expanded, setExpanded] = useState(false);

  return (
    <div className="card card-compact">
      <div className="row-between">
        <div>
          <h3 className="card-title">
            <Layers size={15} />
            AES-256 Process Inspector (First Block · 14 Rounds)
          </h3>
          <p className="card-desc">
            Visualisasi matriks state 4×4 heksadesimal pada setiap tahapan SubBytes, ShiftRows,
            MixColumns, dan AddRoundKey.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-sm"
          aria-expanded={expanded}
          onClick={() => setExpanded((prev) => !prev)}
        >
          {expanded ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
          {expanded ? 'Close Inspector' : 'Open Inspector'}
        </button>
      </div>

      {expanded && (
        <div className="trace-list">
          {trace.map((snap) => (
            <div className="trace-item" key={snap.round}>
              <div className="trace-item-title">{snap.label}</div>
              <div className="matrix-grid mono">
                {snap.matrix.flat().map((cell, idx) => (
                  <span className="matrix-cell" key={idx}>
                    {cell}
                  </span>
                ))}
              </div>
              <div
                className="mono"
                style={{ fontSize: '0.67rem', color: 'var(--text-muted)', marginTop: 7 }}
              >
                {snap.stateHex}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
