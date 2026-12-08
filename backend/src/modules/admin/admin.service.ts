import type { AppEnv } from '../../config/env.js';
import { type DbPool, withTransaction } from '../../db/pool.js';
import { AppError } from '../../errors/AppError.js';
import { recordAuditLog } from '../../security/audit.js';
import type { JwtService } from '../../security/jwt.js';
import { verifyPassword } from '../../security/password.js';
import { decryptTotpSecret, verifyTotpCode } from '../../security/totp.js';
import type {
  AdminLoginBody,
  AdminUsersQuery,
  UpdateSubscriptionBody,
} from './admin.schemas.js';

export class AdminService {
  constructor(
    private readonly pool: DbPool,
    private readonly jwtService: JwtService,
    private readonly env: AppEnv
  ) {}

  async login(input: AdminLoginBody) {
    const res = await this.pool.query<{
      id: string;
      email: string;
      password_hash: string;
      role: 'user' | 'admin';
      totp_secret_enc: string | null;
      totp_enabled: boolean;
    }>(
      `
      SELECT id, email, password_hash, role, totp_secret_enc, totp_enabled
      FROM users
      WHERE email = $1
      `,
      [input.email]
    );

    if (res.rowCount === 0) {
      throw new AppError(401, 'INVALID_CREDENTIALS', 'Credenciales inválidas.');
    }

    const user = res.rows[0];
    if (user.role !== 'admin') {
      throw new AppError(403, 'FORBIDDEN', 'Acceso restringido a administradores.');
    }

    const validPassword = await verifyPassword(user.password_hash, input.password);
    if (!validPassword) {
      await recordAuditLog(this.pool, {
        actorId: user.id,
        action: 'ADMIN_LOGIN_FAILED',
        targetUserId: user.id,
        metadata: { reason: 'invalid_password' },
      });
      throw new AppError(401, 'INVALID_CREDENTIALS', 'Credenciales inválidas.');
    }

    if (!user.totp_enabled || !user.totp_secret_enc) {
      throw new AppError(
        403,
        'MFA_NOT_CONFIGURED',
        'El administrador no tiene 2FA TOTP configurado.'
      );
    }

    const secretBase32 = decryptTotpSecret(
      user.totp_secret_enc,
      this.env.TOTP_ENCRYPTION_KEY
    );
    const validTotp = verifyTotpCode({
      secretBase32,
      code: input.totp_code,
      issuer: this.env.TOTP_ISSUER,
      label: user.email,
    });

    if (!validTotp) {
      await recordAuditLog(this.pool, {
        actorId: user.id,
        action: 'ADMIN_LOGIN_FAILED',
        targetUserId: user.id,
        metadata: { reason: 'invalid_totp' },
      });
      throw new AppError(401, 'INVALID_TOTP', 'Código 2FA inválido o expirado.');
    }

    const signed = await this.jwtService.signAdminToken({
      adminId: user.id,
      ttlSeconds: this.env.ADMIN_TOKEN_TTL_SECONDS,
    });

    return {
      token: signed.token,
      server_time: signed.serverTime,
      expires_at: signed.exp,
    };
  }

  async listUsers(query: AdminUsersQuery) {
    const conditions: string[] = [];
    const params: unknown[] = [];

    if (query.search) {
      params.push(`%${query.search.toLowerCase()}%`);
      conditions.push(`LOWER(u.email) LIKE $${params.length}`);
    }

    if (query.status) {
      params.push(query.status);
      conditions.push(`u.subscription_status = $${params.length}`);
    }

    const whereClause =
      conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';

    const countRes = await this.pool.query<{ total: string }>(
      `SELECT COUNT(*)::text AS total FROM users u ${whereClause}`,
      params
    );
    const total = Number(countRes.rows[0]?.total ?? 0);

    const offset = (query.page - 1) * query.limit;
    const listParams = [...params, query.limit, offset];

    const rowsRes = await this.pool.query<{
      id: string;
      email: string;
      role: string;
      subscription_status: string;
      subscription_expires_at: Date | null;
      max_devices: number;
      active_session_id: string | null;
      created_at: Date;
      device_machine_id_hash: string | null;
      device_name: string | null;
      device_last_seen_at: Date | null;
    }>(
      `
      SELECT
        u.id,
        u.email,
        u.role,
        u.subscription_status,
        u.subscription_expires_at,
        u.max_devices,
        u.active_session_id,
        u.created_at,
        d.machine_id_hash AS device_machine_id_hash,
        d.device_name AS device_name,
        d.last_seen_at AS device_last_seen_at
      FROM users u
      LEFT JOIN LATERAL (
        SELECT machine_id_hash, device_name, last_seen_at
        FROM user_devices
        WHERE user_id = u.id AND is_active = TRUE
        ORDER BY last_seen_at DESC
        LIMIT 1
      ) d ON TRUE
      ${whereClause}
      ORDER BY u.created_at DESC
      LIMIT $${params.length + 1} OFFSET $${params.length + 2}
      `,
      listParams
    );

    const items = rowsRes.rows.map((r) => ({
      id: r.id,
      email: r.email,
      role: r.role,
      subscription_status: r.subscription_status,
      subscription_expires_at: r.subscription_expires_at?.toISOString() ?? null,
      max_devices: r.max_devices,
      has_active_session: Boolean(r.active_session_id),
      created_at: r.created_at.toISOString(),
      active_device: r.device_machine_id_hash
        ? {
            machine_id_hash: r.device_machine_id_hash,
            device_name: r.device_name,
            last_seen_at: r.device_last_seen_at?.toISOString() ?? null,
          }
        : null,
    }));

    return {
      items,
      total,
      page: query.page,
      limit: query.limit,
    };
  }

  async updateSubscription(
    adminId: string,
    targetUserId: string,
    input: UpdateSubscriptionBody
  ) {
    return withTransaction(this.pool, async (tx) => {
      const existingRes = await tx.query<{
        id: string;
        subscription_status: 'active' | 'expired' | 'suspended';
        subscription_expires_at: Date | null;
        max_devices: number;
        active_session_id: string | null;
      }>(
        `
        SELECT id, subscription_status, subscription_expires_at, max_devices, active_session_id
        FROM users
        WHERE id = $1
        FOR UPDATE
        `,
        [targetUserId]
      );

      if (existingRes.rowCount === 0) {
        throw new AppError(404, 'USER_NOT_FOUND', 'Usuario no encontrado.');
      }

      const current = existingRes.rows[0];
      const nextStatus = input.subscription_status ?? current.subscription_status;
      const nextExpiresAt =
        input.subscription_expires_at !== undefined
          ? input.subscription_expires_at
            ? new Date(input.subscription_expires_at)
            : null
          : current.subscription_expires_at;
      const nextMaxDevices = input.max_devices ?? current.max_devices;
      const shouldClearSession =
        nextStatus === 'suspended' || nextStatus === 'expired';

      const updatedRes = await tx.query<{
        id: string;
        email: string;
        subscription_status: string;
        subscription_expires_at: Date | null;
        max_devices: number;
      }>(
        `
        UPDATE users
        SET
          subscription_status = $2,
          subscription_expires_at = $3,
          max_devices = $4,
          active_session_id = CASE WHEN $5::boolean THEN NULL ELSE active_session_id END
        WHERE id = $1
        RETURNING id, email, subscription_status, subscription_expires_at, max_devices
        `,
        [
          targetUserId,
          nextStatus,
          nextExpiresAt,
          nextMaxDevices,
          shouldClearSession,
        ]
      );

      const isExtension =
        nextExpiresAt !== null &&
        (current.subscription_expires_at === null ||
          nextExpiresAt.getTime() > current.subscription_expires_at.getTime());

      await recordAuditLog(tx, {
        actorId: adminId,
        action: isExtension ? 'ADMIN_EXTEND_SUB' : 'ADMIN_UPDATE_SUB',
        targetUserId,
        metadata: {
          previous: {
            subscription_status: current.subscription_status,
            subscription_expires_at:
              current.subscription_expires_at?.toISOString() ?? null,
            max_devices: current.max_devices,
          },
          next: {
            subscription_status: nextStatus,
            subscription_expires_at: nextExpiresAt?.toISOString() ?? null,
            max_devices: nextMaxDevices,
          },
        },
      });

      const u = updatedRes.rows[0];
      return {
        user: {
          id: u.id,
          email: u.email,
          subscription_status: u.subscription_status,
          subscription_expires_at: u.subscription_expires_at?.toISOString() ?? null,
          max_devices: u.max_devices,
        },
      };
    });
  }

  async revokeSession(adminId: string, targetUserId: string) {
    return withTransaction(this.pool, async (tx) => {
      const existingRes = await tx.query<{ id: string }>(
        `SELECT id FROM users WHERE id = $1 FOR UPDATE`,
        [targetUserId]
      );
      if (existingRes.rowCount === 0) {
        throw new AppError(404, 'USER_NOT_FOUND', 'Usuario no encontrado.');
      }

      await tx.query(
        `UPDATE users SET active_session_id = NULL WHERE id = $1`,
        [targetUserId]
      );

      const unlinkedRes = await tx.query(
        `
        UPDATE user_devices
        SET is_active = FALSE, unlinked_at = NOW()
        WHERE user_id = $1 AND is_active = TRUE
        `,
        [targetUserId]
      );

      await recordAuditLog(tx, {
        actorId: adminId,
        action: 'ADMIN_REVOKE_SESSION',
        targetUserId,
        metadata: {
          unlinked_devices: unlinkedRes.rowCount ?? 0,
        },
      });

      return { revoked: true };
    });
  }
}
