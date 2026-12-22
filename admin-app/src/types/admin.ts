export type SubscriptionStatus = 'active' | 'expired' | 'suspended';

export interface ActiveDeviceSummary {
  machine_id_hash: string;
  device_name: string | null;
  last_seen_at: string | null;
}

export interface AdminUserItem {
  id: string;
  email: string;
  role: string;
  subscription_status: SubscriptionStatus;
  subscription_expires_at: string | null;
  max_devices: number;
  has_active_session: boolean;
  created_at: string;
  active_device: ActiveDeviceSummary | null;
}

export interface UsersPageResponse {
  items: AdminUserItem[];
  total: number;
  page: number;
  limit: number;
}

export interface AdminError {
  code: string;
  message: string;
}

export interface AdminPluginItem {
  id: string;
  slug: string;
  name: string;
  category: string;
  tags: string[];
  description: string;
  version: string;
  image_url: string;
  r2_key_windows: string | null;
  r2_key_macos: string | null;
  bundle_name_vst3: string;
  bundle_name_au: string | null;
  file_size_win_bytes: number | null;
  file_size_mac_bytes: number | null;
  sha256_win: string | null;
  sha256_mac: string | null;
  is_published: boolean;
  created_at: string;
  updated_at: string;
}

export interface AdminPluginsListResponse {
  items: AdminPluginItem[];
}

export interface PluginFormPayload {
  slug: string;
  name: string;
  category: string;
  tags: string[];
  description: string;
  version: string;
  image_url: string;
  r2_key_windows: string | null;
  r2_key_macos: string | null;
  bundle_name_vst3: string;
  bundle_name_au: string | null;
  is_published: boolean;
}
