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
