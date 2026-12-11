import { useState, type FormEvent } from 'react';
import type { AdminUserItem, SubscriptionStatus } from '../types/admin';

interface SubscriptionModalProps {
  user: AdminUserItem;
  loading: boolean;
  onClose: () => void;
  onSave: (payload: {
    subscription_status: SubscriptionStatus;
    subscription_expires_at: string | null;
    max_devices: number;
  }) => Promise<void>;
}

function toDatetimeLocalValue(iso: string | null): string {
  if (!iso) return '';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '';
  const offsetMs = date.getTimezoneOffset() * 60_000;
  return new Date(date.getTime() - offsetMs).toISOString().slice(0, 16);
}

export function SubscriptionModal({
  user,
  loading,
  onClose,
  onSave,
}: SubscriptionModalProps) {
  const [status, setStatus] = useState<SubscriptionStatus>(user.subscription_status);
  const [expiresLocal, setExpiresLocal] = useState<string>(
    toDatetimeLocalValue(user.subscription_expires_at)
  );
  const [maxDevices, setMaxDevices] = useState<number>(user.max_devices);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    const expiresIso = expiresLocal ? new Date(expiresLocal).toISOString() : null;
    await onSave({
      subscription_status: status,
      subscription_expires_at: expiresIso,
      max_devices: maxDevices,
    });
  }

  return (
    <div className="modal-backdrop">
      <div className="modal">
        <h2>Editar suscripción</h2>
        <p className="muted">{user.email}</p>

        <form onSubmit={handleSubmit} className="form">
          <label>
            Estado
            <select
              value={status}
              onChange={(e) => setStatus(e.target.value as SubscriptionStatus)}
            >
              <option value="active">Activo</option>
              <option value="expired">Expirado</option>
              <option value="suspended">Suspendido</option>
            </select>
          </label>

          <label>
            Fecha y hora de expiración
            <input
              type="datetime-local"
              value={expiresLocal}
              onChange={(e) => setExpiresLocal(e.target.value)}
            />
          </label>

          <label>
            Máximo de dispositivos
            <input
              type="number"
              min={1}
              max={10}
              value={maxDevices}
              onChange={(e) => setMaxDevices(Number(e.target.value) || 1)}
            />
          </label>

          <div className="modal-actions">
            <button
              type="button"
              className="btn secondary"
              disabled={loading}
              onClick={onClose}
            >
              Cancelar
            </button>
            <button type="submit" className="btn primary" disabled={loading}>
              {loading ? 'Guardando...' : 'Guardar cambios'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
