import { describe, expect, it } from 'vitest';
import { createTestContext, generateTotpToken, seedUser } from './setup.js';

const MACHINE_A = 'a'.repeat(64);

describe('Heartbeat & Session Revocation', () => {
  it('refresca JWT en heartbeat, registra CLOCK_TAMPER y corta acceso tras revocación de admin', async () => {
    const { app, pool } = await createTestContext({ LOGIN_RATE_LIMIT_MAX: 20 });

    const { user } = await seedUser(pool, {
      email: 'user@audiohub.test',
      password: 'Password123!',
    });
    const { user: admin, totpSecret } = await seedUser(pool, {
      email: 'admin@audiohub.test',
      password: 'AdminPassword123!',
      role: 'admin',
    });

    const userLogin = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: {
        email: 'user@audiohub.test',
        password: 'Password123!',
        machine_id_hash: MACHINE_A,
        device_name: 'Workstation',
      },
    });
    expect(userLogin.statusCode).toBe(200);
    const userToken = userLogin.json().token;

    // Heartbeat normal + telemetría de clock tamper
    const hb = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/heartbeat',
      headers: { authorization: `Bearer ${userToken}` },
      payload: { clock_tamper_detected: true },
    });
    expect(hb.statusCode).toBe(200);
    const refreshedToken = hb.json().token;
    expect(typeof refreshedToken).toBe('string');
    expect(pool.auditLogs.some((a) => a.action === 'CLOCK_TAMPER')).toBe(true);

    // Admin inicia sesión con 2FA y revoca la sesión del usuario
    const totp = generateTotpToken(totpSecret!, admin.email);
    const adminLogin = await app.inject({
      method: 'POST',
      url: '/api/v1/admin/login',
      payload: {
        email: admin.email,
        password: 'AdminPassword123!',
        totp_code: totp,
      },
    });
    expect(adminLogin.statusCode).toBe(200);
    const adminToken = adminLogin.json().token;

    const revoke = await app.inject({
      method: 'POST',
      url: `/api/v1/admin/users/${user.id}/revoke-session`,
      headers: { authorization: `Bearer ${adminToken}` },
    });
    expect(revoke.statusCode).toBe(200);
    expect(pool.auditLogs.some((a) => a.action === 'ADMIN_REVOKE_SESSION')).toBe(true);

    // El siguiente heartbeat con el token refrescado debe fallar con 401
    const hbAfterRevoke = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/heartbeat',
      headers: { authorization: `Bearer ${refreshedToken}` },
    });
    expect(hbAfterRevoke.statusCode).toBe(401);
    expect(hbAfterRevoke.json().error.code).toBe('SESSION_REVOKED');
  });
});
