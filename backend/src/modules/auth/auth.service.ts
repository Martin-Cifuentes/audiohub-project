import { randomUUID } from 'node:crypto';
import type { AppEnv } from '../../config/env.js';
import { type DbPool, withTransaction } from '../../db/pool.js';
import { AppError } from '../../errors/AppError.js';
import { recordAuditLog } from '../../security/audit.js';
import type { JwtService, UserTokenClaims } from '../../security/jwt.js';
import { hashPassword, verifyPassword } from '../../security/password.js';
import type { HeartbeatBody, LoginBody, SignupBody } from './auth.schemas.js';

interface UserRow {
  id: string;
  email: string;
  password_hash: string;
  role: 'user' | 'admin';
  subscription_status: 'active' | 'expired' | 'suspended';
  subscription_expires_at: Date | null;
  max_devices: number;
  active_session_id: string | null;
}

interface DeviceRow {
  id: string;
  machine_id_hash: string;
  device_name: string | null;
  last_seen_at: Date;
}

export class AuthService {
  constructor(
    private readonly pool: DbPool,
    private readonly jwtService: JwtService,
    private readonly env: AppEnv
  ) {}

  async signup(input: SignupBody) {
    const existing = await this.pool.query(
      'SELECT id FROM users WHERE email = $1',
      [input.email]
    );
    if (existing.rowCount && existing.rowCount > 0) {
      throw new AppError(409, 'EMAIL_EXISTS', 'El correo ya está registrado.');
    }

    const passwordHash = await hashPassword(input.password);
    const hasTrial = this.env.SIGNUP_TRIAL_DAYS > 0;
    const subscriptionStatus = hasTrial ? 'active' : 'expired';
    const expiresAt = hasTrial
      ? new Date(Date.now() + this.env.SIGNUP_TRIAL_DAYS * 86400 * 1000)
      : null;

    const inserted = await this.pool.query<{
      id: string;
      email: string;
      role: string;
      subscription_status: string;
      subscription_expires_at: Date | null;
    }>(
      `
      INSERT INTO users (email, password_hash, role, subscription_status, subscription_expires_at)
      VALUES ($1, $2, 'user', $3, $4)
      RETURNING id, email, role, subscription_status, subscription_expires_at
      `,
      [input.email, passwordHash, subscriptionStatus, expiresAt]
    );

    return {
      user: inserted.rows[0],
    };
  }

  async login(input: LoginBody) {
    const loginResult = await withTransaction(this.pool, async (tx) => {
      const userRes = await tx.query<UserRow>(
        `
        SELECT id, email, password_hash, role, subscription_status,
               subscription_expires_at, max_devices, active_session_id
        FROM users
        WHERE email = $1
        FOR UPDATE
        `,
        [input.email]
      );

      if (userRes.rowCount === 0) {
        throw new AppError(401, 'INVALID_CREDENTIALS', 'Credenciales inválidas.');
      }

      const user = userRes.rows[0];
      const validPassword = await verifyPassword(user.password_hash, input.password);
      if (!validPassword) {
        throw new AppError(401, 'INVALID_CREDENTIALS', 'Credenciales inválidas.');
      }

      if (user.subscription_status === 'suspended') {
        throw new AppError(
          403,
          'SUBSCRIPTION_SUSPENDED',
          'Tu suscripción está suspendida.'
        );
      }

      if (
        user.subscription_status !== 'active' ||
        !user.subscription_expires_at ||
        user.subscription_expires_at.getTime() <= Date.now()
      ) {
        throw new AppError(
          403,
          'SUBSCRIPTION_EXPIRED',
          'Tu suscripción ha expirado o no está activa.'
        );
      }

      const devicesRes = await tx.query<DeviceRow>(
        `
        SELECT id, machine_id_hash, device_name, last_seen_at
        FROM user_devices
        WHERE user_id = $1 AND is_active = TRUE
        FOR UPDATE
        `,
        [user.id]
      );

      const activeDevices = devicesRes.rows;
      const matchingDevice = activeDevices.find(
        (d) => d.machine_id_hash === input.machine_id_hash
      );

      if (matchingDevice) {
        await tx.query(
          `
          UPDATE user_devices
          SET last_seen_at = NOW(), device_name = $2
          WHERE id = $1
          `,
          [matchingDevice.id, input.device_name]
        );
      } else {
        if (activeDevices.length >= user.max_devices) {
          if (!input.force_unlink) {
            const existing = activeDevices[0];
            throw new AppError(
              403,
              'DEVICE_LIMIT_REACHED',
              'Límite de dispositivos alcanzado. Desvincula el equipo actual para continuar.',
              {
                active_device: {
                  device_name: existing?.device_name ?? 'Dispositivo desconocido',
                  last_seen_at: existing?.last_seen_at ?? null,
                },
              }
            );
          }

          await tx.query(
            `
            UPDATE user_devices
            SET is_active = FALSE, unlinked_at = NOW()
            WHERE user_id = $1 AND is_active = TRUE
            `,
            [user.id]
          );

          await recordAuditLog(tx, {
            actorId: user.id,
            action: 'DEVICE_FORCE_UNLINK',
            targetUserId: user.id,
            metadata: {
              new_machine_id_hash: input.machine_id_hash,
              previous_device_count: activeDevices.length,
            },
          });
        }

        await tx.query(
          `
          INSERT INTO user_devices (user_id, machine_id_hash, device_name, is_active, last_seen_at)
          VALUES ($1, $2, $3, TRUE, NOW())
          `,
          [user.id, input.machine_id_hash, input.device_name]
        );
      }

      const sessionId = randomUUID();
      await tx.query(
        `
        UPDATE users
        SET active_session_id = $2
        WHERE id = $1
        `,
        [user.id, sessionId]
      );

      return {
        userId: user.id,
        role: user.role,
        sessionId,
        subscriptionExpiresAt: user.subscription_expires_at,
      };
    });

    const signed = await this.jwtService.signUserToken({
      userId: loginResult.userId,
      role: loginResult.role,
      machineIdHash: input.machine_id_hash,
      sessionId: loginResult.sessionId,
      subscriptionExpiresAt: loginResult.subscriptionExpiresAt,
      offlineGraceDays: this.env.OFFLINE_GRACE_DAYS,
    });

    return {
      token: signed.token,
      server_time: signed.serverTime,
      ttl_seconds: signed.ttlSeconds,
      subscription_expires_at: loginResult.subscriptionExpiresAt.toISOString(),
      session_id: loginResult.sessionId,
    };
  }

  async heartbeat(claims: UserTokenClaims, body: HeartbeatBody) {
    const result = await withTransaction(this.pool, async (tx) => {
      const userRes = await tx.query<{
        id: string;
        role: 'user' | 'admin';
        subscription_status: 'active' | 'expired' | 'suspended';
        subscription_expires_at: Date | null;
        active_session_id: string | null;
      }>(
        `
        SELECT id, role, subscription_status, subscription_expires_at, active_session_id
        FROM users
        WHERE id = $1
        FOR UPDATE
        `,
        [claims.sub]
      );

      if (userRes.rowCount === 0) {
        throw new AppError(401, 'SESSION_REVOKED', 'Usuario no encontrado.');
      }

      const user = userRes.rows[0];
      if (!user.active_session_id || user.active_session_id !== claims.sid) {
        throw new AppError(401, 'SESSION_REVOKED', 'Sesión revocada.');
      }

      if (user.subscription_status === 'suspended') {
        throw new AppError(
          403,
          'SUBSCRIPTION_SUSPENDED',
          'Tu suscripción está suspendida.'
        );
      }

      if (
        user.subscription_status !== 'active' ||
        !user.subscription_expires_at ||
        user.subscription_expires_at.getTime() <= Date.now()
      ) {
        throw new AppError(
          403,
          'SUBSCRIPTION_EXPIRED',
          'Tu suscripción ha expirado.'
        );
      }

      const deviceRes = await tx.query<{ id: string }>(
        `
        UPDATE user_devices
        SET last_seen_at = NOW()
        WHERE user_id = $1 AND machine_id_hash = $2 AND is_active = TRUE
        RETURNING id
        `,
        [claims.sub, claims.mid]
      );

      if (deviceRes.rowCount === 0) {
        throw new AppError(
          401,
          'DEVICE_UNLINKED',
          'El dispositivo actual fue desvinculado.'
        );
      }

      if (body.clock_tamper_detected) {
        await recordAuditLog(tx, {
          actorId: claims.sub,
          action: 'CLOCK_TAMPER',
          targetUserId: claims.sub,
          metadata: { machine_id_hash: claims.mid },
        });
      }

      return {
        userId: user.id,
        role: user.role,
        subscriptionExpiresAt: user.subscription_expires_at,
      };
    });

    const signed = await this.jwtService.signUserToken({
      userId: result.userId,
      role: result.role,
      machineIdHash: claims.mid,
      sessionId: claims.sid,
      subscriptionExpiresAt: result.subscriptionExpiresAt,
      offlineGraceDays: this.env.OFFLINE_GRACE_DAYS,
    });

    return {
      token: signed.token,
      server_time: signed.serverTime,
      ttl_seconds: signed.ttlSeconds,
      subscription_expires_at: result.subscriptionExpiresAt.toISOString(),
    };
  }
}
