import { generateKeyPairSync, randomUUID } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { buildApp } from '../src/app.js';
import type { AppEnv } from '../src/config/env.js';
import type { DbClient, DbPool, QueryResult } from '../src/db/pool.js';
import { JwtService } from '../src/security/jwt.js';
import type { PresignedUrlProvider } from '../src/storage/r2.js';
import { hashPassword } from '../src/security/password.js';
import { encryptTotpSecret } from '../src/security/totp.js';
import * as OTPAuth from 'otpauth';

export interface MockUser {
  id: string;
  email: string;
  password_hash: string;
  role: 'user' | 'admin';
  subscription_status: 'active' | 'expired' | 'suspended';
  subscription_expires_at: Date | null;
  max_devices: number;
  active_session_id: string | null;
  totp_secret_enc: string | null;
  totp_enabled: boolean;
  created_at: Date;
  updated_at: Date;
}

export interface MockDevice {
  id: string;
  user_id: string;
  machine_id_hash: string;
  device_name: string | null;
  is_active: boolean;
  last_seen_at: Date;
  unlinked_at: Date | null;
}

export interface MockAuditLog {
  id: string;
  actor_id: string | null;
  action: string;
  target_user_id: string | null;
  metadata: Record<string, unknown>;
  created_at: Date;
}

export interface MockPlugin {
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
  created_at: Date;
  updated_at: Date;
}

export interface MockUserActivePlugin {
  user_id: string;
  plugin_id: string;
  installed_version: string;
  activated_at: Date;
}

/**
 * Pool en memoria que implementa las consultas SQL del MVP para pruebas
 * deterministas de integración HTTP + criptografía + reglas de negocio.
 */
export class InMemoryDbPool implements DbPool {
  users: MockUser[] = [];
  devices: MockDevice[] = [];
  auditLogs: MockAuditLog[] = [];
  plugins: MockPlugin[] = [];
  userActivePlugins: MockUserActivePlugin[] = [];
  private txLock: Promise<void> = Promise.resolve();

  private snapshot() {
    return {
      users: this.users.map((u) => ({ ...u })),
      devices: this.devices.map((d) => ({ ...d })),
      auditLogs: this.auditLogs.map((a) => ({ ...a })),
      plugins: this.plugins.map((p) => ({ ...p, tags: [...p.tags] })),
      userActivePlugins: this.userActivePlugins.map((u) => ({ ...u })),
    };
  }

  private restore(snap: ReturnType<InMemoryDbPool['snapshot']>) {
    this.users = snap.users;
    this.devices = snap.devices;
    this.auditLogs = snap.auditLogs;
    this.plugins = snap.plugins;
    this.userActivePlugins = snap.userActivePlugins;
  }

  async connect(): Promise<DbClient> {
    let releaseLock!: () => void;
    const prev = this.txLock;
    this.txLock = new Promise<void>((res) => {
      releaseLock = res;
    });
    await prev;

    let snap: ReturnType<InMemoryDbPool['snapshot']> | null = null;

    return {
      query: async <T extends Record<string, unknown>>(
        text: string,
        params: unknown[] = []
      ): Promise<QueryResult<T>> => {
        const trimmed = text.trim().toUpperCase();
        if (trimmed === 'BEGIN') {
          snap = this.snapshot();
          return { rows: [], rowCount: 0 };
        }
        if (trimmed === 'COMMIT') {
          snap = null;
          return { rows: [], rowCount: 0 };
        }
        if (trimmed === 'ROLLBACK') {
          if (snap) this.restore(snap);
          snap = null;
          return { rows: [], rowCount: 0 };
        }
        return this.query<T>(text, params);
      },
      release: () => {
        releaseLock();
      },
    };
  }

  async end(): Promise<void> {}

  async query<T extends Record<string, unknown>>(
    text: string,
    params: unknown[] = []
  ): Promise<QueryResult<T>> {
    const sql = text.replace(/\s+/g, ' ').trim();

    // SELECT id FROM users WHERE email = $1
    if (sql.startsWith('SELECT id FROM users WHERE email = $1')) {
      const email = params[0] as string;
      const found = this.users.filter((u) => u.email === email).map((u) => ({ id: u.id }));
      return { rows: found as unknown as T[], rowCount: found.length };
    }

    // INSERT INTO users (...)
    if (sql.startsWith('INSERT INTO users')) {
      const [email, passwordHash, subscriptionStatus, expiresAt] = params as [
        string,
        string,
        'active' | 'expired' | 'suspended',
        Date | null,
      ];
      const now = new Date();
      const user: MockUser = {
        id: randomUUID(),
        email,
        password_hash: passwordHash,
        role: 'user',
        subscription_status: subscriptionStatus,
        subscription_expires_at: expiresAt,
        max_devices: 1,
        active_session_id: null,
        totp_secret_enc: null,
        totp_enabled: false,
        created_at: now,
        updated_at: now,
      };
      this.users.push(user);
      return { rows: [user] as unknown as T[], rowCount: 1 };
    }

    // SELECT ... FROM users WHERE email = $1 (login / admin login)
    if (sql.includes('FROM users WHERE email = $1')) {
      const email = params[0] as string;
      const found = this.users.filter((u) => u.email === email).map((u) => ({ ...u }));
      return { rows: found as unknown as T[], rowCount: found.length };
    }

    // SELECT ... FROM users WHERE id = $1
    if (sql.includes('FROM users WHERE id = $1')) {
      const id = params[0] as string;
      const found = this.users.filter((u) => u.id === id).map((u) => ({ ...u }));
      return { rows: found as unknown as T[], rowCount: found.length };
    }

    // SELECT ... FROM user_devices WHERE user_id = $1 AND is_active = TRUE
    if (sql.includes('FROM user_devices WHERE user_id = $1 AND is_active = TRUE')) {
      const userId = params[0] as string;
      const found = this.devices
        .filter((d) => d.user_id === userId && d.is_active)
        .map((d) => ({ ...d }));
      return { rows: found as unknown as T[], rowCount: found.length };
    }

    // UPDATE user_devices SET last_seen_at = NOW(), device_name = $2 WHERE id = $1
    if (sql.startsWith('UPDATE user_devices SET last_seen_at = NOW(), device_name = $2 WHERE id = $1')) {
      const [id, deviceName] = params as [string, string];
      const dev = this.devices.find((d) => d.id === id);
      if (dev) {
        dev.last_seen_at = new Date();
        dev.device_name = deviceName;
      }
      return { rows: [], rowCount: dev ? 1 : 0 };
    }

    // UPDATE user_devices SET is_active = FALSE, unlinked_at = NOW() WHERE user_id = $1 AND machine_id_hash = $2 AND is_active = TRUE
    if (
      sql.startsWith(
        'UPDATE user_devices SET is_active = FALSE, unlinked_at = NOW() WHERE user_id = $1 AND machine_id_hash = $2 AND is_active = TRUE'
      )
    ) {
      const [userId, machineHash] = params as [string, string];
      let count = 0;
      for (const d of this.devices) {
        if (d.user_id === userId && d.machine_id_hash === machineHash && d.is_active) {
          d.is_active = false;
          d.unlinked_at = new Date();
          count++;
        }
      }
      return { rows: [], rowCount: count };
    }

    // UPDATE user_devices SET is_active = FALSE, unlinked_at = NOW() WHERE user_id = $1 AND is_active = TRUE
    if (
      sql.startsWith(
        'UPDATE user_devices SET is_active = FALSE, unlinked_at = NOW() WHERE user_id = $1 AND is_active = TRUE'
      )
    ) {
      const [userId] = params as [string];
      let count = 0;
      for (const d of this.devices) {
        if (d.user_id === userId && d.is_active) {
          d.is_active = false;
          d.unlinked_at = new Date();
          count++;
        }
      }
      return { rows: [], rowCount: count };
    }

    // UPDATE user_devices SET last_seen_at = NOW() WHERE user_id = $1 AND machine_id_hash = $2 AND is_active = TRUE RETURNING id
    if (
      sql.startsWith(
        'UPDATE user_devices SET last_seen_at = NOW() WHERE user_id = $1 AND machine_id_hash = $2 AND is_active = TRUE RETURNING id'
      )
    ) {
      const [userId, machineHash] = params as [string, string];
      const dev = this.devices.find(
        (d) => d.user_id === userId && d.machine_id_hash === machineHash && d.is_active
      );
      if (dev) {
        dev.last_seen_at = new Date();
        return { rows: [{ id: dev.id }] as unknown as T[], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    }

    // INSERT INTO user_devices
    if (sql.startsWith('INSERT INTO user_devices')) {
      const [userId, machineHash, deviceName] = params as [string, string, string];
      const dev: MockDevice = {
        id: randomUUID(),
        user_id: userId,
        machine_id_hash: machineHash,
        device_name: deviceName,
        is_active: true,
        last_seen_at: new Date(),
        unlinked_at: null,
      };
      this.devices.push(dev);
      return { rows: [dev] as unknown as T[], rowCount: 1 };
    }

    // UPDATE users SET active_session_id = $2 WHERE id = $1
    if (sql.startsWith('UPDATE users SET active_session_id = $2 WHERE id = $1')) {
      const [id, sid] = params as [string, string];
      const user = this.users.find((u) => u.id === id);
      if (user) user.active_session_id = sid;
      return { rows: [], rowCount: user ? 1 : 0 };
    }

    // UPDATE users SET active_session_id = NULL WHERE id = $1
    if (sql.startsWith('UPDATE users SET active_session_id = NULL WHERE id = $1')) {
      const [id] = params as [string];
      const user = this.users.find((u) => u.id === id);
      if (user) user.active_session_id = null;
      return { rows: [], rowCount: user ? 1 : 0 };
    }

    // UPDATE users SET subscription_status = $2 ...
    if (sql.startsWith('UPDATE users SET subscription_status = $2')) {
      const [id, status, expiresAt, maxDevices, clearSession] = params as [
        string,
        'active' | 'expired' | 'suspended',
        Date | null,
        number,
        boolean,
      ];
      const user = this.users.find((u) => u.id === id);
      if (!user) return { rows: [], rowCount: 0 };
      user.subscription_status = status;
      user.subscription_expires_at = expiresAt;
      user.max_devices = maxDevices;
      if (clearSession) user.active_session_id = null;
      user.updated_at = new Date();
      return { rows: [user] as unknown as T[], rowCount: 1 };
    }

    // INSERT INTO audit_logs
    if (sql.startsWith('INSERT INTO audit_logs')) {
      const [actorId, action, targetUserId, metadataJson] = params as [
        string | null,
        string,
        string | null,
        string,
      ];
      const entry: MockAuditLog = {
        id: randomUUID(),
        actor_id: actorId,
        action,
        target_user_id: targetUserId,
        metadata: JSON.parse(metadataJson),
        created_at: new Date(),
      };
      this.auditLogs.push(entry);
      return { rows: [entry] as unknown as T[], rowCount: 1 };
    }

    // Admin COUNT(*) FROM users
    if (sql.startsWith('SELECT COUNT(*)::text AS total FROM users u')) {
      const filtered = this.filterAdminUsers(sql, params);
      return { rows: [{ total: String(filtered.length) }] as unknown as T[], rowCount: 1 };
    }

    // Admin listUsers
    if (sql.includes('FROM users u LEFT JOIN LATERAL')) {
      const limit = params[params.length - 2] as number;
      const offset = params[params.length - 1] as number;
      const filterParams = params.slice(0, params.length - 2);
      const filtered = this.filterAdminUsers(sql, filterParams)
        .sort((a, b) => b.created_at.getTime() - a.created_at.getTime())
        .slice(offset, offset + limit)
        .map((u) => {
          const activeDev = this.devices.find((d) => d.user_id === u.id && d.is_active);
          return {
            ...u,
            device_machine_id_hash: activeDev?.machine_id_hash ?? null,
            device_name: activeDev?.device_name ?? null,
            device_last_seen_at: activeDev?.last_seen_at ?? null,
          };
        });
      return { rows: filtered as unknown as T[], rowCount: filtered.length };
    }

    // --- PLUGINS QUERIES ---
    // SELECT id FROM plugins WHERE slug = $1
    if (sql.startsWith('SELECT id FROM plugins WHERE slug = $1')) {
      const slug = params[0] as string;
      const found = this.plugins.filter((p) => p.slug === slug).map((p) => ({ id: p.id }));
      return { rows: found as unknown as T[], rowCount: found.length };
    }

    // INSERT INTO plugins (...)
    if (sql.startsWith('INSERT INTO plugins')) {
      const now = new Date();
      const plugin: MockPlugin = {
        id: randomUUID(),
        slug: params[0] as string,
        name: params[1] as string,
        category: params[2] as string,
        tags: [...((params[3] as string[]) ?? [])],
        description: params[4] as string,
        version: params[5] as string,
        image_url: params[6] as string,
        r2_key_windows: (params[7] as string | null) ?? null,
        r2_key_macos: (params[8] as string | null) ?? null,
        bundle_name_vst3: params[9] as string,
        bundle_name_au: (params[10] as string | null) ?? null,
        file_size_win_bytes: (params[11] as number | null) ?? null,
        file_size_mac_bytes: (params[12] as number | null) ?? null,
        sha256_win: (params[13] as string | null) ?? null,
        sha256_mac: (params[14] as string | null) ?? null,
        is_published: Boolean(params[15]),
        created_at: now,
        updated_at: now,
      };
      this.plugins.push(plugin);
      return { rows: [{ ...plugin }] as unknown as T[], rowCount: 1 };
    }

    // SELECT ... FROM plugins WHERE id = $1 AND is_published = TRUE
    if (sql.includes('FROM plugins WHERE id = $1 AND is_published = TRUE')) {
      const id = params[0] as string;
      const found = this.plugins
        .filter((p) => p.id === id && p.is_published)
        .map((p) => ({ ...p }));
      return { rows: found as unknown as T[], rowCount: found.length };
    }

    // SELECT ... FROM plugins WHERE id = $1
    if (sql.includes('FROM plugins WHERE id = $1')) {
      const id = params[0] as string;
      const found = this.plugins
        .filter((p) => p.id === id)
        .map((p) => ({ ...p }));
      return { rows: found as unknown as T[], rowCount: found.length };
    }

    // UPDATE plugins SET is_published = FALSE WHERE id = $1
    if (sql.startsWith('UPDATE plugins SET is_published = FALSE WHERE id = $1')) {
      const id = params[0] as string;
      const p = this.plugins.find((x) => x.id === id);
      if (p) {
        p.is_published = false;
        p.updated_at = new Date();
      }
      return { rows: [], rowCount: p ? 1 : 0 };
    }

    // UPDATE plugins SET slug = $2 ...
    if (sql.startsWith('UPDATE plugins SET slug = $2')) {
      const id = params[0] as string;
      const p = this.plugins.find((x) => x.id === id);
      if (!p) return { rows: [], rowCount: 0 };
      p.slug = params[1] as string;
      p.name = params[2] as string;
      p.category = params[3] as string;
      p.tags = [...((params[4] as string[]) ?? [])];
      p.description = params[5] as string;
      p.version = params[6] as string;
      p.image_url = params[7] as string;
      p.r2_key_windows = (params[8] as string | null) ?? null;
      p.r2_key_macos = (params[9] as string | null) ?? null;
      p.bundle_name_vst3 = params[10] as string;
      p.bundle_name_au = (params[11] as string | null) ?? null;
      p.file_size_win_bytes = (params[12] as number | null) ?? null;
      p.file_size_mac_bytes = (params[13] as number | null) ?? null;
      p.sha256_win = (params[14] as string | null) ?? null;
      p.sha256_mac = (params[15] as string | null) ?? null;
      p.is_published = Boolean(params[16]);
      p.updated_at = new Date();
      return { rows: [{ ...p }] as unknown as T[], rowCount: 1 };
    }

    // DELETE FROM plugins WHERE id = $1
    if (sql.startsWith('DELETE FROM plugins WHERE id = $1')) {
      const id = params[0] as string;
      const before = this.plugins.length;
      this.plugins = this.plugins.filter((p) => p.id !== id);
      this.userActivePlugins = this.userActivePlugins.filter((u) => u.plugin_id !== id);
      return { rows: [], rowCount: before - this.plugins.length };
    }

    // Admin list all plugins
    if (sql.includes('FROM plugins ORDER BY created_at DESC')) {
      const sorted = [...this.plugins]
        .sort((a, b) => b.created_at.getTime() - a.created_at.getTime())
        .map((p) => ({ ...p }));
      return { rows: sorted as unknown as T[], rowCount: sorted.length };
    }

    // User list published plugins with LEFT JOIN user_active_plugins
    if (sql.includes('FROM plugins p LEFT JOIN user_active_plugins uap')) {
      const userId = params[0] as string;
      let idx = 1;
      let list = this.plugins.filter((p) => p.is_published);

      if (sql.includes('LOWER(p.category) =')) {
        const cat = params[idx++] as string;
        list = list.filter((p) => p.category.toLowerCase() === cat);
      }
      if (sql.includes('unnest(p.tags)')) {
        const tag = params[idx++] as string;
        list = list.filter((p) => p.tags.some((t) => t.toLowerCase() === tag));
      }
      if (sql.includes('LOWER(p.name) LIKE')) {
        const pattern = (params[idx++] as string).replace(/%/g, '');
        list = list.filter(
          (p) =>
            p.name.toLowerCase().includes(pattern) ||
            p.description.toLowerCase().includes(pattern)
        );
      }

      const rows = list
        .sort((a, b) => a.name.localeCompare(b.name))
        .map((p) => {
          const active = this.userActivePlugins.find(
            (u) => u.user_id === userId && u.plugin_id === p.id
          );
          return {
            ...p,
            installed_version: active?.installed_version ?? null,
            activated_at: active?.activated_at ?? null,
          };
        });
      return { rows: rows as unknown as T[], rowCount: rows.length };
    }

    // INSERT INTO user_active_plugins
    if (sql.startsWith('INSERT INTO user_active_plugins')) {
      const [userId, pluginId, installedVersion] = params as [string, string, string];
      const existing = this.userActivePlugins.find(
        (u) => u.user_id === userId && u.plugin_id === pluginId
      );
      if (existing) {
        existing.installed_version = installedVersion;
        existing.activated_at = new Date();
      } else {
        this.userActivePlugins.push({
          user_id: userId,
          plugin_id: pluginId,
          installed_version: installedVersion,
          activated_at: new Date(),
        });
      }
      return { rows: [], rowCount: 1 };
    }

    // DELETE FROM user_active_plugins
    if (sql.startsWith('DELETE FROM user_active_plugins')) {
      const [userId, pluginId] = params as [string, string];
      const before = this.userActivePlugins.length;
      this.userActivePlugins = this.userActivePlugins.filter(
        (u) => !(u.user_id === userId && u.plugin_id === pluginId)
      );
      const removed = before - this.userActivePlugins.length;
      return {
        rows: (removed > 0 ? [{ plugin_id: pluginId }] : []) as unknown as T[],
        rowCount: removed,
      };
    }

    throw new Error(`Consulta SQL no soportada en InMemoryDbPool: ${sql}`);
  }

  private filterAdminUsers(sql: string, params: unknown[]): MockUser[] {
    let list = [...this.users];
    let idx = 0;
    if (sql.includes('LOWER(u.email) LIKE')) {
      const pattern = (params[idx++] as string).replace(/%/g, '');
      list = list.filter((u) => u.email.toLowerCase().includes(pattern));
    }
    if (sql.includes('u.subscription_status =')) {
      const status = params[idx++] as string;
      list = list.filter((u) => u.subscription_status === status);
    }
    return list;
  }
}

export async function createTestContext(
  overrides?: Partial<AppEnv>,
  r2Override?: PresignedUrlProvider
): Promise<{
  app: FastifyInstance;
  pool: InMemoryDbPool;
  env: AppEnv;
  r2: PresignedUrlProvider;
}> {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const env: AppEnv = {
    NODE_ENV: 'test',
    HOST: '127.0.0.1',
    PORT: 0,
    LOG_LEVEL: 'silent',
    DATABASE_URL: 'postgresql://test:test@localhost:5432/test',
    DATABASE_SSL: false,
    ED25519_PRIVATE_KEY_PEM: privateKey,
    ED25519_PUBLIC_KEY_PEM: publicKey,
    JWT_ISSUER: 'audiohub-auth-core',
    JWT_AUDIENCE: 'audiohub-desktop',
    OFFLINE_GRACE_DAYS: 7,
    ADMIN_TOKEN_TTL_SECONDS: 28800,
    SIGNUP_TRIAL_DAYS: 0,
    TOTP_ENCRYPTION_KEY: 'a'.repeat(64),
    TOTP_ISSUER: 'AudioHub Admin',
    LOGIN_RATE_LIMIT_MAX: 5,
    LOGIN_RATE_LIMIT_WINDOW_MS: 60000,
    R2_BUCKET_NAME: 'audiohub-plugins-test',
    R2_PRESIGNED_TTL_SECONDS: 300,
    ...overrides,
  };

  const r2: PresignedUrlProvider = r2Override ?? {
    ttlSeconds: env.R2_PRESIGNED_TTL_SECONDS,
    async getDownloadUrl(objectKey: string) {
      return `https://mock.r2.cloudflarestorage.com/${env.R2_BUCKET_NAME}/${objectKey}?X-Amz-Expires=${env.R2_PRESIGNED_TTL_SECONDS}`;
    },
  };

  const pool = new InMemoryDbPool();
  const app = await buildApp({ env, pool, r2, logger: false });
  return { app, pool, env, r2 };
}

export function _unusedJwtServiceRef() {
  return JwtService;
}

export async function seedUser(
  pool: InMemoryDbPool,
  opts: {
    email: string;
    password: string;
    role?: 'user' | 'admin';
    subscription_status?: 'active' | 'expired' | 'suspended';
    subscription_expires_at?: Date | null;
    max_devices?: number;
    totp_key_hex?: string;
  }
): Promise<{ user: MockUser; totpSecret?: OTPAuth.Secret }> {
  const passwordHash = await hashPassword(opts.password);
  const now = new Date();
  let totpSecret: OTPAuth.Secret | undefined;
  let totpEnc: string | null = null;
  let totpEnabled = false;

  if (opts.role === 'admin') {
    totpSecret = new OTPAuth.Secret({ size: 20 });
    totpEnc = encryptTotpSecret(
      totpSecret.base32,
      opts.totp_key_hex ?? 'a'.repeat(64)
    );
    totpEnabled = true;
  }

  const user: MockUser = {
    id: randomUUID(),
    email: opts.email.toLowerCase(),
    password_hash: passwordHash,
    role: opts.role ?? 'user',
    subscription_status: opts.subscription_status ?? 'active',
    subscription_expires_at:
      opts.subscription_expires_at === undefined
        ? new Date(Date.now() + 30 * 86400 * 1000)
        : opts.subscription_expires_at,
    max_devices: opts.max_devices ?? 1,
    active_session_id: null,
    totp_secret_enc: totpEnc,
    totp_enabled: totpEnabled,
    created_at: now,
    updated_at: now,
  };
  pool.users.push(user);
  return { user, totpSecret };
}

export function generateTotpToken(
  secret: OTPAuth.Secret,
  email: string,
  issuer = 'AudioHub Admin'
): string {
  const totp = new OTPAuth.TOTP({
    issuer,
    label: email,
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    secret,
  });
  return totp.generate();
}
