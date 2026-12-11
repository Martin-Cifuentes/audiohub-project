import { invoke } from '@tauri-apps/api/core';
import { useState, type FormEvent } from 'react';
import type { ActiveDeviceInfo, CommandError, UiSessionState } from '../types/ipc';

interface AuthScreenProps {
  deviceIdShort: string;
  onAuthenticated: (state: UiSessionState) => void;
}

export function AuthScreen({ deviceIdShort, onAuthenticated }: AuthScreenProps) {
  const [mode, setMode] = useState<'login' | 'signup'>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [conflictDevice, setConflictDevice] = useState<ActiveDeviceInfo | null>(null);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);
    setLoading(true);

    try {
      if (mode === 'signup') {
        await invoke('signup', { email, password });
        setInfo('Cuenta creada. Un administrador debe activar tu suscripción para iniciar sesión.');
        setMode('login');
      } else {
        const nextState = await invoke<UiSessionState>('login', { email, password });
        onAuthenticated(nextState);
      }
    } catch (err) {
      const cmdErr = err as CommandError;
      if (cmdErr?.code === 'DEVICE_LIMIT_REACHED') {
        setConflictDevice(
          cmdErr.active_device ?? {
            device_name: 'Otro equipo',
            last_seen_at: null,
          }
        );
      } else {
        setError(cmdErr?.message ?? 'Error al procesar la solicitud.');
      }
    } finally {
      setLoading(false);
    }
  }

  async function handleForceUnlink() {
    setLoading(true);
    setError(null);
    try {
      const nextState = await invoke<UiSessionState>('login_force_unlink', {
        email,
        password,
      });
      setConflictDevice(null);
      onAuthenticated(nextState);
    } catch (err) {
      const cmdErr = err as CommandError;
      setConflictDevice(null);
      setError(cmdErr?.message ?? 'No se pudo desvincular el equipo anterior.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="card">
      <div className="brand">
        <h1>AudioHub</h1>
        <span className="pill">Equipo: {deviceIdShort}</span>
      </div>

      <div className="tabs">
        <button
          type="button"
          className={mode === 'login' ? 'tab active' : 'tab'}
          onClick={() => {
            setMode('login');
            setError(null);
            setInfo(null);
          }}
        >
          Iniciar sesión
        </button>
        <button
          type="button"
          className={mode === 'signup' ? 'tab active' : 'tab'}
          onClick={() => {
            setMode('signup');
            setError(null);
            setInfo(null);
          }}
        >
          Registrarse
        </button>
      </div>

      <form onSubmit={handleSubmit} className="form">
        <label>
          Correo electrónico
          <input
            type="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="usuario@ejemplo.com"
          />
        </label>

        <label>
          Contraseña
          <input
            type="password"
            required
            minLength={8}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="••••••••"
          />
        </label>

        {error && <div className="alert error">{error}</div>}
        {info && <div className="alert info">{info}</div>}

        <button type="submit" className="btn primary" disabled={loading}>
          {loading
            ? 'Procesando...'
            : mode === 'login'
              ? 'Ingresar'
              : 'Crear cuenta'}
        </button>
      </form>

      {conflictDevice && (
        <div className="modal-backdrop">
          <div className="modal">
            <h2>Límite de dispositivo alcanzado</h2>
            <p>
              Tu cuenta ya está vinculada a <strong>{conflictDevice.device_name}</strong>.
              Solo se permite 1 dispositivo activo a la vez.
            </p>
            {conflictDevice.last_seen_at && (
              <p className="muted">
                Última actividad: {new Date(conflictDevice.last_seen_at).toLocaleString()}
              </p>
            )}
            <div className="modal-actions">
              <button
                type="button"
                className="btn secondary"
                disabled={loading}
                onClick={() => setConflictDevice(null)}
              >
                Cancelar
              </button>
              <button
                type="button"
                className="btn danger"
                disabled={loading}
                onClick={handleForceUnlink}
              >
                Desvincular equipo anterior e ingresar
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
