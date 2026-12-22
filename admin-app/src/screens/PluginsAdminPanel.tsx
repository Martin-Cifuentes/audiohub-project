import { invoke } from '@tauri-apps/api/core';
import { useCallback, useEffect, useState } from 'react';
import { PluginModal } from '../components/PluginModal';
import type {
  AdminError,
  AdminPluginItem,
  AdminPluginsListResponse,
  PluginFormPayload,
} from '../types/admin';

interface PluginsAdminPanelProps {
  onUnauthorized: () => void;
}

export function PluginsAdminPanel({ onUnauthorized }: PluginsAdminPanelProps) {
  const [plugins, setPlugins] = useState<AdminPluginItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<AdminPluginItem | null>(null);

  const loadPlugins = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const resp = await invoke<AdminPluginsListResponse>('fetch_admin_plugins');
      setPlugins(resp.items);
    } catch (err) {
      const adminErr = err as AdminError;
      if (adminErr?.code === 'UNAUTHORIZED' || adminErr?.code === 'INVALID_TOKEN') {
        onUnauthorized();
        return;
      }
      setError(adminErr?.message ?? 'Error cargando catálogo de plugins.');
    } finally {
      setLoading(false);
    }
  }, [onUnauthorized]);

  useEffect(() => {
    void loadPlugins();
  }, [loadPlugins]);

  async function handleSave(payload: PluginFormPayload) {
    setSaving(true);
    setError(null);
    try {
      if (editing) {
        await invoke('update_plugin', {
          pluginId: editing.id,
          payload,
        });
      } else {
        await invoke('create_plugin', { payload });
      }
      setModalOpen(false);
      setEditing(null);
      await loadPlugins();
    } catch (err) {
      setError((err as AdminError)?.message ?? 'Error guardando plugin.');
    } finally {
      setSaving(false);
    }
  }

  async function handleTogglePublish(plugin: AdminPluginItem) {
    setError(null);
    try {
      await invoke('update_plugin', {
        pluginId: plugin.id,
        payload: { is_published: !plugin.is_published },
      });
      await loadPlugins();
    } catch (err) {
      setError((err as AdminError)?.message ?? 'Error actualizando publicación.');
    }
  }

  async function handleDelete(plugin: AdminPluginItem) {
    if (
      !window.confirm(
        `¿Eliminar definitivamente "${plugin.name}" del catálogo? (Si solo quieres ocultarlo, usa Despublicar).`
      )
    ) {
      return;
    }
    setError(null);
    try {
      await invoke('delete_plugin', { pluginId: plugin.id, hard: true });
      await loadPlugins();
    } catch (err) {
      setError((err as AdminError)?.message ?? 'Error eliminando plugin.');
    }
  }

  return (
    <div>
      <section className="filters">
        <button
          type="button"
          className="btn primary"
          onClick={() => {
            setEditing(null);
            setModalOpen(true);
          }}
        >
          + Nuevo Plugin
        </button>
        <button
          type="button"
          className="btn secondary"
          disabled={loading}
          onClick={() => void loadPlugins()}
        >
          Actualizar catálogo
        </button>
      </section>

      {error && <div className="alert error">{error}</div>}

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Nombre / Slug</th>
              <th>Categoría</th>
              <th>Versión</th>
              <th>Bundles / R2</th>
              <th>Publicado</th>
              <th>Acciones</th>
            </tr>
          </thead>
          <tbody>
            {plugins.length === 0 ? (
              <tr>
                <td colSpan={6} className="empty">
                  {loading
                    ? 'Cargando plugins...'
                    : 'Aún no hay plugins registrados en el catálogo.'}
                </td>
              </tr>
            ) : (
              plugins.map((p) => (
                <tr key={p.id}>
                  <td>
                    <div className="cell-main">{p.name}</div>
                    <div className="cell-sub">{p.slug}</div>
                  </td>
                  <td>{p.category}</td>
                  <td>v{p.version}</td>
                  <td>
                    <div className="cell-main">{p.bundle_name_vst3}</div>
                    <div className="cell-sub">
                      {p.r2_key_windows ? 'Win ✓' : 'Win —'} ·{' '}
                      {p.r2_key_macos ? 'Mac ✓' : 'Mac —'}
                    </div>
                  </td>
                  <td>
                    <span className={`badge ${p.is_published ? 'active' : 'expired'}`}>
                      {p.is_published ? 'Sí' : 'No'}
                    </span>
                  </td>
                  <td>
                    <div className="row-actions">
                      <button
                        type="button"
                        className="btn sm secondary"
                        onClick={() => {
                          setEditing(p);
                          setModalOpen(true);
                        }}
                      >
                        Editar
                      </button>
                      <button
                        type="button"
                        className="btn sm primary"
                        onClick={() => void handleTogglePublish(p)}
                      >
                        {p.is_published ? 'Despublicar' : 'Publicar'}
                      </button>
                      <button
                        type="button"
                        className="btn sm danger"
                        onClick={() => void handleDelete(p)}
                      >
                        Eliminar
                      </button>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {modalOpen && (
        <PluginModal
          plugin={editing}
          loading={saving}
          onClose={() => {
            setModalOpen(false);
            setEditing(null);
          }}
          onSave={handleSave}
        />
      )}
    </div>
  );
}
