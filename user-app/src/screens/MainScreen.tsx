import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type {
  CommandError,
  DownloadProgressEvent,
  PluginCatalogItem,
  PluginDownloadResponse,
  PluginsListResponse,
  UiSessionState,
} from '../types/ipc';

interface MainScreenProps {
  deviceIdShort: string;
  remainingSeconds: number;
  offlineMode: boolean;
  onUnlinked: (state: UiSessionState) => void;
}

const COOLDOWN_MS = 3000;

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

function formatBytes(bytes: number | null): string | null {
  if (!bytes || bytes <= 0) return null;
  if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function MainScreen({
  deviceIdShort,
  remainingSeconds,
  offlineMode,
  onUnlinked,
}: MainScreenProps) {
  const [tab, setTab] = useState<'all' | 'active'>('all');
  const [search, setSearch] = useState('');
  const [selectedCategory, setSelectedCategory] = useState<string>('Todos');
  const [selectedTag, setSelectedTag] = useState<string | null>(null);
  const [systemOs, setSystemOs] = useState<'windows' | 'macos'>('windows');

  const [plugins, setPlugins] = useState<PluginCatalogItem[]>([]);
  const [localInstalledIds, setLocalInstalledIds] = useState<Set<string>>(new Set());
  const [loadingCatalog, setLoadingCatalog] = useState(false);
  const [unlinking, setUnlinking] = useState(false);
  const [bannerError, setBannerError] = useState<string | null>(null);
  const [busyPluginIds, setBusyPluginIds] = useState<Set<string>>(new Set());
  const [cooldownIds, setCooldownIds] = useState<Set<string>>(new Set());
  const [progressByPlugin, setProgressByPlugin] = useState<
    Record<string, DownloadProgressEvent>
  >({});

  const cooldownTimers = useRef<Record<string, number>>({});

  useEffect(() => {
    invoke<string>('get_system_os')
      .then((os) => {
        if (os === 'macos') setSystemOs('macos');
        else setSystemOs('windows');
      })
      .catch(() => setSystemOs('windows'));

    const unlistenPromise = listen<DownloadProgressEvent>(
      'plugin-download-progress',
      (event) => {
        setProgressByPlugin((prev) => ({
          ...prev,
          [event.payload.plugin_id]: event.payload,
        }));
      }
    );

    return () => {
      void unlistenPromise.then((u) => u());
      Object.values(cooldownTimers.current).forEach((t) => window.clearTimeout(t));
    };
  }, []);

  const loadCatalog = useCallback(async () => {
    setLoadingCatalog(true);
    setBannerError(null);
    try {
      const resp = await invoke<PluginsListResponse>('fetch_plugins', {
        category: null,
        search: null,
        tag: null,
      });
      setPlugins(resp.items);

      const bundleInfo = resp.items.map((p) => ({
        id: p.id,
        bundle_name_vst3: p.bundle_name_vst3,
        bundle_name_au: p.bundle_name_au,
      }));
      const installed = await invoke<string[]>('scan_local_plugins', {
        plugins: bundleInfo,
      });
      setLocalInstalledIds(new Set(installed));
    } catch (err) {
      const cmdErr = err as CommandError;
      setBannerError(cmdErr?.message ?? 'No se pudo cargar el catálogo de plugins.');
    } finally {
      setLoadingCatalog(false);
    }
  }, []);

  useEffect(() => {
    void loadCatalog();
  }, [loadCatalog]);

  const startCooldown = (pluginId: string) => {
    setCooldownIds((prev) => new Set(prev).add(pluginId));
    if (cooldownTimers.current[pluginId]) {
      window.clearTimeout(cooldownTimers.current[pluginId]);
    }
    cooldownTimers.current[pluginId] = window.setTimeout(() => {
      setCooldownIds((prev) => {
        const next = new Set(prev);
        next.delete(pluginId);
        return next;
      });
    }, COOLDOWN_MS);
  };

  async function handleInstallOrUpdate(plugin: PluginCatalogItem) {
    setBannerError(null);
    setBusyPluginIds((prev) => new Set(prev).add(plugin.id));
    setProgressByPlugin((prev) => ({
      ...prev,
      [plugin.id]: {
        plugin_id: plugin.id,
        phase: 'downloading',
        downloaded_bytes: 0,
        total_bytes: null,
        percent: 0,
      },
    }));

    try {
      const dl = await invoke<PluginDownloadResponse>('get_plugin_download_url', {
        pluginId: plugin.id,
        os: systemOs,
      });

      await invoke('install_plugin', {
        pluginId: plugin.id,
        version: dl.version,
        downloadUrl: dl.download_url,
        bundleNameVst3: dl.bundle_name_vst3,
        bundleNameAu: dl.bundle_name_au,
        sha256Checksum: dl.sha256_checksum,
      });

      await invoke('activate_plugin', {
        pluginId: plugin.id,
        installedVersion: dl.version,
      });

      setLocalInstalledIds((prev) => new Set(prev).add(plugin.id));
      setPlugins((prev) =>
        prev.map((p) =>
          p.id === plugin.id
            ? { ...p, is_active: true, installed_version: dl.version }
            : p
        )
      );
    } catch (err) {
      const cmdErr = err as CommandError;
      setBannerError(cmdErr?.message ?? `Error instalando ${plugin.name}.`);
    } finally {
      setBusyPluginIds((prev) => {
        const next = new Set(prev);
        next.delete(plugin.id);
        return next;
      });
      setProgressByPlugin((prev) => {
        const next = { ...prev };
        delete next[plugin.id];
        return next;
      });
      startCooldown(plugin.id);
    }
  }

  async function handleRemove(plugin: PluginCatalogItem) {
    setBannerError(null);
    setBusyPluginIds((prev) => new Set(prev).add(plugin.id));
    try {
      await invoke('remove_plugin', {
        bundleNameVst3: plugin.bundle_name_vst3,
        bundleNameAu: plugin.bundle_name_au,
      });
      await invoke('deactivate_plugin', { pluginId: plugin.id });

      setLocalInstalledIds((prev) => {
        const next = new Set(prev);
        next.delete(plugin.id);
        return next;
      });
      setPlugins((prev) =>
        prev.map((p) =>
          p.id === plugin.id
            ? { ...p, is_active: false, installed_version: null }
            : p
        )
      );
    } catch (err) {
      const cmdErr = err as CommandError;
      if (cmdErr?.code === 'ERR_PLUGIN_IN_USE') {
        setBannerError('Cierra tu DAW antes de quitar este plugin.');
      } else {
        setBannerError(cmdErr?.message ?? `Error quitando ${plugin.name}.`);
      }
    } finally {
      setBusyPluginIds((prev) => {
        const next = new Set(prev);
        next.delete(plugin.id);
        return next;
      });
      startCooldown(plugin.id);
    }
  }

  async function handleUnlink() {
    setUnlinking(true);
    try {
      const nextState = await invoke<UiSessionState>('unlink_and_logout');
      onUnlinked(nextState);
    } finally {
      setUnlinking(false);
    }
  }

  const categories = useMemo(() => {
    const unique = new Set<string>();
    plugins.forEach((p) => unique.add(p.category));
    return ['Todos', ...Array.from(unique).sort()];
  }, [plugins]);

  const availableTags = useMemo(() => {
    const unique = new Set<string>();
    plugins.forEach((p) => p.tags.forEach((t) => unique.add(t)));
    return Array.from(unique).sort();
  }, [plugins]);

  const filteredPlugins = useMemo(() => {
    const q = search.trim().toLowerCase();
    return plugins.filter((p) => {
      const isInstalled = localInstalledIds.has(p.id);
      if (tab === 'active' && !isInstalled && !p.is_active) return false;
      if (selectedCategory !== 'Todos' && p.category !== selectedCategory) return false;
      if (selectedTag && !p.tags.includes(selectedTag)) return false;
      if (
        q &&
        !p.name.toLowerCase().includes(q) &&
        !p.description.toLowerCase().includes(q) &&
        !p.category.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [plugins, localInstalledIds, tab, selectedCategory, selectedTag, search]);

  return (
    <div className="catalog-shell">
      <header className="catalog-header">
        <div className="header-left">
          <h1>AudioHub</h1>
          <span className={offlineMode ? 'badge warn' : 'badge ok'}>
            {offlineMode ? 'Modo Offline' : 'Conectado'}
          </span>
          <span className="pill">
            Suscripción: {formatDuration(remainingSeconds)}
          </span>
          <span className="pill">ID: {deviceIdShort}</span>
        </div>
        <div className="header-right">
          <button
            type="button"
            className="btn secondary sm"
            disabled={loadingCatalog}
            onClick={() => void loadCatalog()}
          >
            {loadingCatalog ? 'Actualizando...' : 'Actualizar'}
          </button>
          <button
            type="button"
            className="btn danger sm"
            disabled={unlinking}
            onClick={() => void handleUnlink()}
          >
            {unlinking ? 'Cerrando...' : 'Cerrar sesión y desvincular'}
          </button>
        </div>
      </header>

      <div className="catalog-toolbar">
        <div className="tabs inline-tabs">
          <button
            type="button"
            className={tab === 'all' ? 'tab active' : 'tab'}
            onClick={() => setTab('all')}
          >
            Todos los Plugins ({plugins.length})
          </button>
          <button
            type="button"
            className={tab === 'active' ? 'tab active' : 'tab'}
            onClick={() => setTab('active')}
          >
            Mis Plugins Activos ({localInstalledIds.size})
          </button>
        </div>

        <input
          type="search"
          className="search-input"
          placeholder="Buscar plugins por nombre, categoría o descripción..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      </div>

      <div className="filters-bar">
        <div className="chips-row">
          {categories.map((cat) => (
            <button
              key={cat}
              type="button"
              className={selectedCategory === cat ? 'chip active' : 'chip'}
              onClick={() => setSelectedCategory(cat)}
            >
              {cat}
            </button>
          ))}
        </div>

        {availableTags.length > 0 && (
          <div className="chips-row tags-row">
            {availableTags.map((tag) => (
              <button
                key={tag}
                type="button"
                className={selectedTag === tag ? 'chip tag active' : 'chip tag'}
                onClick={() => setSelectedTag((prev) => (prev === tag ? null : tag))}
              >
                #{tag}
              </button>
            ))}
          </div>
        )}
      </div>

      {bannerError && (
        <div className="alert error banner-row">
          <span>{bannerError}</span>
          <button
            type="button"
            className="btn-link"
            onClick={() => setBannerError(null)}
          >
            Cerrar
          </button>
        </div>
      )}

      {loadingCatalog && plugins.length === 0 ? (
        <div className="empty-state">Cargando catálogo de plugins...</div>
      ) : filteredPlugins.length === 0 ? (
        <div className="empty-state">
          {tab === 'active'
            ? 'No tienes plugins activos instalados en este equipo.'
            : 'No se encontraron plugins con esos filtros.'}
        </div>
      ) : (
        <section className="plugins-grid">
          {filteredPlugins.map((plugin) => {
            const isInstalled = localInstalledIds.has(plugin.id);
            const hasUpdate =
              isInstalled &&
              plugin.installed_version !== null &&
              plugin.installed_version !== plugin.version;
            const isBusy = busyPluginIds.has(plugin.id);
            const inCooldown = cooldownIds.has(plugin.id);
            const progress = progressByPlugin[plugin.id];
            const binaryAvailable =
              systemOs === 'macos' ? plugin.has_macos : plugin.has_windows;
            const sizeLabel = formatBytes(
              systemOs === 'macos'
                ? plugin.file_size_mac_bytes
                : plugin.file_size_win_bytes
            );

            return (
              <article key={plugin.id} className="plugin-card">
                <div className="plugin-thumb">
                  <img
                    src={plugin.image_url}
                    alt={plugin.name}
                    onError={(e) => {
                      e.currentTarget.style.display = 'none';
                    }}
                  />
                  <span className="plugin-category-tag">{plugin.category}</span>
                </div>

                <div className="plugin-body">
                  <div className="plugin-title-row">
                    <h3>{plugin.name}</h3>
                    <span className="version-badge">v{plugin.version}</span>
                  </div>

                  <p className="plugin-desc">{plugin.description}</p>

                  <div className="plugin-meta">
                    <span>{plugin.bundle_name_vst3}</span>
                    {sizeLabel && <span>{sizeLabel}</span>}
                  </div>

                  {progress && (
                    <div className="progress-wrap">
                      <div className="progress-track">
                        <div
                          className="progress-fill"
                          style={{ width: `${progress.percent ?? 100}%` }}
                        />
                      </div>
                      <span className="progress-label">
                        {progress.phase === 'installing'
                          ? 'Instalando...'
                          : `Descargando ${progress.percent ?? 0}%`}
                      </span>
                    </div>
                  )}

                  <div className="plugin-actions">
                    {!isInstalled ? (
                      <button
                        type="button"
                        className="btn primary full"
                        disabled={isBusy || inCooldown || !binaryAvailable}
                        onClick={() => void handleInstallOrUpdate(plugin)}
                      >
                        {isBusy
                          ? 'Instalando...'
                          : !binaryAvailable
                            ? `No disponible (${systemOs})`
                            : inCooldown
                              ? 'Espera...'
                              : 'Agregar'}
                      </button>
                    ) : hasUpdate ? (
                      <>
                        <button
                          type="button"
                          className="btn primary"
                          disabled={isBusy || inCooldown || !binaryAvailable}
                          onClick={() => void handleInstallOrUpdate(plugin)}
                        >
                          {isBusy ? 'Actualizando...' : 'Actualizar'}
                        </button>
                        <button
                          type="button"
                          className="btn secondary"
                          disabled={isBusy || inCooldown}
                          onClick={() => void handleRemove(plugin)}
                        >
                          Quitar
                        </button>
                      </>
                    ) : (
                      <button
                        type="button"
                        className="btn secondary full"
                        disabled={isBusy || inCooldown}
                        onClick={() => void handleRemove(plugin)}
                      >
                        {isBusy
                          ? 'Quitando...'
                          : inCooldown
                            ? 'Espera...'
                            : 'Quitar'}
                      </button>
                    )}
                  </div>
                </div>
              </article>
            );
          })}
        </section>
      )}
    </div>
  );
}
