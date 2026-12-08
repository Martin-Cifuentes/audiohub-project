import { describe, expect, it } from 'vitest';
import { createTestContext, generateTotpToken, seedUser } from './setup.js';

const MACHINE_A = 'a'.repeat(64);

describe('Admin RBAC, 2FA TOTP & Audit Logs', () => {
  it('bloquea acceso admin a usuarios normales y exige TOTP válido', async () => {
    const { app, pool } = await createTestContext({ LOGIN_RATE_LIMIT_MAX: 20 });

    const { user: normalUser } = await seedUser(pool, {
      email: 'normal@audiohub.test',
      password: 'Password123!',
      role: 'user',
    });

    const { user: adminUser, totpSecret } = await seedUser(pool, {
      email: 'boss@audiohub.test',
      password: 'AdminPassword123!',
      role: 'admin',
    });

    // Usuario normal intenta usar su JWT en /api/v1/admin/users -> 403
    const userLogin = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: {
        email: normalUser.email,
        password: 'Password123!',
        machine_id_hash: MACHINE_A,
        device_name: 'PC-User',
      },
    });
    const userToken = userLogin.json().token;

    const forbiddenRes = await app.inject({
      method: 'GET',
      url: '/api/v1/admin/users',
      headers: { authorization: `Bearer ${userToken}` },
    });
    expect(forbiddenRes.statusCode).toBe(403);

    // Admin intenta login con código TOTP inválido -> 401 INVALID_TOTP + audit log
    const badTotpRes = await app.inject({
      method: 'POST',
      url: '/api/v1/admin/login',
      payload: {
        email: adminUser.email,
        password: 'AdminPassword123!',
        totp_code: '000000',
      },
    });
    expect(badTotpRes.statusCode).toBe(401);
    expect(badTotpRes.json().error.code).toBe('INVALID_TOTP');
    expect(pool.auditLogs.some((a) => a.action === 'ADMIN_LOGIN_FAILED')).toBe(true);

    // Admin inicia sesión con TOTP válido
    const validTotp = generateTotpToken(totpSecret!, adminUser.email);
    const adminLogin = await app.inject({
      method: 'POST',
      url: '/api/v1/admin/login',
      payload: {
        email: adminUser.email,
        password: 'AdminPassword123!',
        totp_code: validTotp,
      },
    });
    expect(adminLogin.statusCode).toBe(200);
    const adminToken = adminLogin.json().token;

    // Lista usuarios con filtro
    const listRes = await app.inject({
      method: 'GET',
      url: '/api/v1/admin/users?search=normal',
      headers: { authorization: `Bearer ${adminToken}` },
    });
    expect(listRes.statusCode).toBe(200);
    expect(listRes.json().items).toHaveLength(1);
    expect(listRes.json().items[0].email).toBe('normal@audiohub.test');

    // Extiende suscripción y verifica audit_logs
    const futureIso = new Date(Date.now() + 60 * 86400 * 1000).toISOString();
    const patchRes = await app.inject({
      method: 'PATCH',
      url: `/api/v1/admin/users/${normalUser.id}/subscription`,
      headers: { authorization: `Bearer ${adminToken}` },
      payload: {
        subscription_status: 'active',
        subscription_expires_at: futureIso,
      },
    });
    expect(patchRes.statusCode).toBe(200);
    expect(patchRes.json().user.subscription_expires_at).toBe(futureIso);
    expect(pool.auditLogs.some((a) => a.action === 'ADMIN_EXTEND_SUB')).toBe(true);
  });
});
