import { invoke } from '@tauri-apps/api/core';
import { useState, type FormEvent } from 'react';
import type { AdminError } from '../types/admin';

interface AdminLoginScreenProps {
  onLoggedIn: () => void;
}

export function AdminLoginScreen({ onLoggedIn }: AdminLoginScreenProps) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      await invoke('admin_login', {
        email,
        password,
        totpCode,
      });
      onLoggedIn();
    } catch (err) {
      const adminErr = err as AdminError;
      setError(adminErr?.message ?? 'Error al iniciar sesión.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="login-wrap">
      <div className="login-card">
        <h1>AudioHub Admin</h1>
        <p className="muted">Consola local de administración con 2FA obligatorio</p>

        <form onSubmit={handleSubmit} className="form">
          <label>
            Correo de administrador
            <input
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="admin@audiohub.local"
            />
          </label>

          <label>
            Contraseña
            <input
              type="password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••••••"
            />
          </label>

          <label>
            Código 2FA (TOTP)
            <input
              type="text"
              inputMode="numeric"
              pattern="\d{6}"
              maxLength={6}
              required
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, ''))}
              placeholder="123456"
            />
          </label>

          {error && <div className="alert error">{error}</div>}

          <button type="submit" className="btn primary" disabled={loading}>
            {loading ? 'Verificando...' : 'Ingresar al Panel'}
          </button>
        </form>
      </div>
    </div>
  );
}
