import { invoke } from '@tauri-apps/api/core';
import { useCallback, useEffect, useState } from 'react';
import { StatusBadge } from '../components/StatusBadge';
import { SubscriptionModal } from '../components/SubscriptionModal';
import { PluginsAdminPanel } from './PluginsAdminPanel';
import type {
  AdminError,
  AdminUserItem,
  SubscriptionStatus,
  UsersPageResponse,
} from '../types/admin';

interface UsersDashboardScreenProps {
  onLogout: () => void;
}

function shortHash(hash: string): string {
  if (hash.length <= 14) return hash;
  return `${hash.slice(0, 8)}...${hash.slice(-4)}`;
}

export function UsersDashboardScreen({ onLogout }: UsersDashboardScreenProps) {
  const [activeTab, setActiveTab] = useState<'users' | 'plugins'>('users');
  const [search, setSearch] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<string>('');
  const [page, setPage] = useState(1);
  const [data, setData] = useState<UsersPageResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [actionLoadingId, setActionLoadingId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [editingUser, setEditingUser] = useState<AdminUserItem | null>(null);

  useEffect(() => {
    const t = setTimeout(() => {
      setPage(1);
      setDebouncedSearch(search);
    }, 300);
    return () => clearTimeout(t);
  }, [search]);

  const loadUsers = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const resp = await invoke<UsersPageResponse>('fetch_users', {
        search: debouncedSearch || null,
        status: statusFilter || null,
        page,
        limit: 15,
      });
      setData(resp);
    } catch (err) {
      const adminErr = err as AdminError;
      if (adminErr?.code === 'UNAUTHORIZED' || adminErr?.code === 'INVALID_TOKEN') {
        onLogout();
        return;
      }
      setError(adminErr?.message ?? 'Error cargando usuarios.');
    } finally {
      setLoading(false);
    }
  }, [debouncedSearch, statusFilter, page, onLogout]);

  useEffect(() => {
    void loadUsers();
  }, [loadUsers]);

  async function handleToggleStatus(user: AdminUserItem) {
    const nextStatus: SubscriptionStatus =
      user.subscription_status === 'active' ? 'suspended' : 'active';
    setActionLoadingId(user.id);
    setError(null);
    try {
      await invoke('update_user_subscription', {
        userId: user.id,
        subscriptionStatus: nextStatus,
        subscriptionExpiresAt: null,
        maxDevices: null,
      });
      await loadUsers();
    } catch (err) {
      setError((err as AdminError)?.message ?? 'No se pudo actualizar el estado.');
    } finally {
      setActionLoadingId(null);
    }
  }

  async function handleAdd30Days(user: AdminUserItem) {
    const baseMs = Math.max(
      Date.now(),
      user.subscription_expires_at
        ? new Date(user.subscription_expires_at).getTime()
        : 0
    );
    const nextIso = new Date(baseMs + 30 * 86400 * 1000).toISOString();

    setActionLoadingId(user.id);
    setError(null);
    try {
      await invoke('update_user_subscription', {
        userId: user.id,
        subscriptionStatus: 'active',
        subscriptionExpiresAt: nextIso,
        maxDevices: null,
      });
      await loadUsers();
    } catch (err) {
      setError((err as AdminError)?.message ?? 'No se pudo extender la suscripción.');
    } finally {
      setActionLoadingId(null);
    }
  }

  async function handleRevokeSession(user: AdminUserItem) {
    if (!window.confirm(`¿Revocar sesión y desvincular dispositivo de ${user.email}?`)) {
      return;
    }
    setActionLoadingId(user.id);
    setError(null);
    try {
      await invoke('revoke_user_session', { userId: user.id });
      await loadUsers();
    } catch (err) {
      setError((err as AdminError)?.message ?? 'No se pudo revocar la sesión.');
    } finally {
      setActionLoadingId(null);
    }
  }

  async function handleLogout() {
    await invoke('admin_logout');
    onLogout();
  }

  const totalPages = data ? Math.max(1, Math.ceil(data.total / data.limit)) : 1;

  return (
    <div className="dashboard">
      <header className="topbar">
        <div>
          <h1>AudioHub — Consola de Administración</h1>
          <span className="muted">Panel local de administración</span>
        </div>
        <button type="button" className="btn secondary" onClick={handleLogout}>
          Cerrar sesión
        </button>
      </header>

      <div className="admin-tabs">
        <button
          type="button"
          className={activeTab === 'users' ? 'tab active' : 'tab'}
          onClick={() => setActiveTab('users')}
        >
          Usuarios y Suscripciones
        </button>
        <button
          type="button"
          className={activeTab === 'plugins' ? 'tab active' : 'tab'}
          onClick={() => setActiveTab('plugins')}
        >
          Catálogo de Plugins
        </button>
      </div>

      {activeTab === 'plugins' ? (
        <PluginsAdminPanel onUnauthorized={onLogout} />
      ) : (
        <>
      <section className="filters">
        <input
          type="search"
          placeholder="Buscar por correo..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select
          value={statusFilter}
          onChange={(e) => {
            setPage(1);
            setStatusFilter(e.target.value);
          }}
        >
          <option value="">Todos los estados</option>
          <option value="active">Activo</option>
          <option value="expired">Expirado</option>
          <option value="suspended">Suspendido</option>
        </select>
        <button
          type="button"
          className="btn secondary"
          disabled={loading}
          onClick={() => void loadUsers()}
        >
          Actualizar
        </button>
      </section>

      {error && <div className="alert error">{error}</div>}

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Email</th>
              <th>Estado</th>
              <th>Expiración</th>
              <th>Dispositivo vinculado</th>
              <th>Acciones</th>
            </tr>
          </thead>
          <tbody>
            {!data || data.items.length === 0 ? (
              <tr>
                <td colSpan={5} className="empty">
                  {loading ? 'Cargando usuarios...' : 'No se encontraron usuarios.'}
                </td>
              </tr>
            ) : (
              data.items.map((u) => {
                const busy = actionLoadingId === u.id;
                return (
                  <tr key={u.id}>
                    <td>
                      <div className="cell-main">{u.email}</div>
                      <div className="cell-sub">{u.role}</div>
                    </td>
                    <td>
                      <StatusBadge status={u.subscription_status} />
                    </td>
                    <td>
                      {u.subscription_expires_at
                        ? new Date(u.subscription_expires_at).toLocaleString()
                        : 'Sin fecha'}
                    </td>
                    <td>
                      {u.active_device ? (
                        <div>
                          <div className="cell-main">
                            {u.active_device.device_name ?? 'Sin nombre'}
                          </div>
                          <div className="cell-sub">
                            {shortHash(u.active_device.machine_id_hash)}
                          </div>
                        </div>
                      ) : (
                        <span className="muted">Ninguno</span>
                      )}
                    </td>
                    <td>
                      <div className="row-actions">
                        <button
                          type="button"
                          className="btn sm secondary"
                          disabled={busy}
                          onClick={() => void handleToggleStatus(u)}
                        >
                          {u.subscription_status === 'active' ? 'Suspender' : 'Activar'}
                        </button>
                        <button
                          type="button"
                          className="btn sm primary"
                          disabled={busy}
                          onClick={() => void handleAdd30Days(u)}
                        >
                          +30 días
                        </button>
                        <button
                          type="button"
                          className="btn sm secondary"
                          disabled={busy}
                          onClick={() => setEditingUser(u)}
                        >
                          Fecha
                        </button>
                        <button
                          type="button"
                          className="btn sm danger"
                          disabled={busy || (!u.has_active_session && !u.active_device)}
                          onClick={() => void handleRevokeSession(u)}
                        >
                          Revocar
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      <footer className="pagination">
        <span className="muted">
          Página {page} de {totalPages} ({data?.total ?? 0} usuarios)
        </span>
        <div className="row-actions">
          <button
            type="button"
            className="btn sm secondary"
            disabled={page <= 1 || loading}
            onClick={() => setPage((p) => p - 1)}
          >
            Anterior
          </button>
          <button
            type="button"
            className="btn sm secondary"
            disabled={page >= totalPages || loading}
            onClick={() => setPage((p) => p + 1)}
          >
            Siguiente
          </button>
        </div>
      </footer>

      {editingUser && (
        <SubscriptionModal
          user={editingUser}
          loading={actionLoadingId === editingUser.id}
          onClose={() => setEditingUser(null)}
          onSave={async (payload) => {
            setActionLoadingId(editingUser.id);
            setError(null);
            try {
              await invoke('update_user_subscription', {
                userId: editingUser.id,
                subscriptionStatus: payload.subscription_status,
                subscriptionExpiresAt: payload.subscription_expires_at,
                maxDevices: payload.max_devices,
              });
              setEditingUser(null);
              await loadUsers();
            } catch (err) {
              setError((err as AdminError)?.message ?? 'Error actualizando suscripción.');
            } finally {
              setActionLoadingId(null);
            }
          }}
        />
      )}
        </>
      )}
    </div>
  );
}
