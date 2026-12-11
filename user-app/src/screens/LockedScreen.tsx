import { invoke } from '@tauri-apps/api/core';
import { useState } from 'react';
import type { LockReason, UiSessionState } from '../types/ipc';

interface LockedScreenProps {
  deviceIdShort: string;
  reason: LockReason;
  message: string;
  onStateChange: (state: UiSessionState) => void;
}

const TITLES: Record<LockReason, string> = {
  subscription_expired: 'Suscripción expirada o suspendida',
  session_revoked: 'Sesión revocada',
  clock_tampered: 'Manipulación de reloj detectada',
  offline_grace_expired: 'Tiempo offline agotado',
};

export function LockedScreen({
  deviceIdShort,
  reason,
  message,
  onStateChange,
}: LockedScreenProps) {
  const [loading, setLoading] = useState(false);

  async function handleRetry() {
    setLoading(true);
    try {
      const nextState = await invoke<UiSessionState>('retry_connection');
      onStateChange(nextState);
    } finally {
      setLoading(false);
    }
  }

  async function handleLogout() {
    setLoading(true);
    try {
      const nextState = await invoke<UiSessionState>('unlink_and_logout');
      onStateChange(nextState);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="card locked-card">
      <div className="status-row">
        <span className="badge danger">Acceso bloqueado</span>
        <span className="pill">ID: {deviceIdShort}</span>
      </div>

      <h2>{TITLES[reason]}</h2>
      <p className="alert error">{message}</p>

      <div className="actions-col">
        <button
          type="button"
          className="btn primary"
          disabled={loading}
          onClick={handleRetry}
        >
          {loading ? 'Verificando...' : 'Reintentar conexión'}
        </button>
        <button
          type="button"
          className="btn secondary"
          disabled={loading}
          onClick={handleLogout}
        >
          Volver al inicio de sesión
        </button>
      </div>
    </div>
  );
}
