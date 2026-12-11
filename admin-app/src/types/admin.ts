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
