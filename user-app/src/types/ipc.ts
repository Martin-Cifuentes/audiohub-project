export type LockReason =
  | 'subscription_expired'
  | 'session_revoked'
  | 'clock_tampered'
  | 'offline_grace_expired';

export type UiSessionState =
  | {
      status: 'unauthenticated';
      device_id_short: string;
    }
  | {
      status: 'active';
      device_id_short: string;
      remaining_seconds: number;
      subscription_expires_at: string | null;
      offline_mode: boolean;
    }
  | {
      status: 'locked';
      device_id_short: string;
      reason: LockReason;
      message: string;
    };

export interface ActiveDeviceInfo {
  device_name: string;
  last_seen_at: string | null;
}

export interface CommandError {
  code: string;
  message: string;
  active_device?: ActiveDeviceInfo | null;
}

export interface PluginCatalogItem {
  id: string;
  slug: string;
  name: string;
  category: string;
  tags: string[];
  description: string;
  version: string;
  image_url: string;
  bundle_name_vst3: string;
  bundle_name_au: string | null;
  has_windows: boolean;
  has_macos: boolean;
  file_size_win_bytes: number | null;
  file_size_mac_bytes: number | null;
  is_active: boolean;
  installed_version: string | null;
  activated_at: string | null;
}

export interface PluginsListResponse {
  items: PluginCatalogItem[];
}

export interface PluginDownloadResponse {
  download_url: string;
  version: string;
  bundle_name_vst3: string;
  bundle_name_au: string | null;
  sha256_checksum: string | null;
  expires_in_seconds: number;
}

export interface DownloadProgressEvent {
  plugin_id: string;
  phase: 'downloading' | 'installing' | string;
  downloaded_bytes: number;
  total_bytes: number | null;
  percent: number | null;
}
