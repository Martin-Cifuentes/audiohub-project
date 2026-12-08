import { invoke } from '@tauri-apps/api/core';
import { useState } from 'react';
import type { UiSessionState } from '../types/ipc';

interface MainScreenProps {
  deviceIdShort: string;
  remainingSeconds: number;
  offlineMode: boolean;
  onUnlinked: (state: UiSessionState) => void;
}

function formatDuration(totalSeconds: number): string {
  const days = Math.floor(totalSeconds / 86400);
  const hours = Math.floor((totalSeconds % 86400) / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;

  if (days > 0) {
    return `${days}d ${hours}h ${minutes}m`;
  }
  return `${hours}h ${minutes}m ${seconds}s`;
}

export function MainScreen({
  deviceIdShort,
  remainingSeconds,
  offlineMode,
  onUnlinked,
}: MainScreenProps) {
  const [loading, setLoading] = useState(false);

  async function handleUnlink() {
    setLoading(true);
    try {
      const nextState = await invoke<UiSessionState>('unlink_and_logout');
      onUnlinked(nextState);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="card main-card">
      <div className="status-row">
        <span className={offlineMode ? 'badge warn' : 'badge ok'}>
          {offlineMode ? 'Modo Offline' : 'Conectado'}
        </span>
        <span className="pill">ID: {deviceIdShort}</span>
      </div>

      <div className="hero">
        <h1>Hola mundo</h1>
        <p className="muted">Licencia verificada por núcleo criptográfico Rust</p>
      </div>

      <div className="info-box">
        <span className="label">Tiempo restante de sesión/suscripción</span>
        <strong className="countdown">{formatDuration(remainingSeconds)}</strong>
      </div>

      <button
        type="button"
        className="btn danger"
        disabled={loading}
        onClick={handleUnlink}
      >
        {loading ? 'Desvinculando...' : 'Cerrar sesión y desvincular este equipo'}
      </button>
    </div>
  );
}
