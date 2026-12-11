import { describe, expect, it } from 'vitest';
import { decodeJwt } from 'jose';
import { createTestContext, seedUser } from './setup.js';

const MACHINE_A = 'a'.repeat(64);

describe('Auth & JWT Security', () => {
  it('crea cuenta con role=user y subscription_status=expired por defecto', async () => {
    const { app } = await createTestContext();

    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/signup',
      payload: {
        email: 'nuevo@audiohub.test',
        password: 'PasswordSegura123!',
      },
    });

    expect(res.statusCode).toBe(201);
    const body = res.json();
    expect(body.user.email).toBe('nuevo@audiohub.test');
    expect(body.user.role).toBe('user');
    expect(body.user.subscription_status).toBe('expired');
  });

  it('rechaza login si la suscripción está expirada o suspendida', async () => {
    const { app, pool } = await createTestContext();

    await seedUser(pool, {
      email: 'expired@audiohub.test',
      password: 'Password123!',
      subscription_status: 'expired',
      subscription_expires_at: new Date(Date.now() - 3600 * 1000),
    });

    await seedUser(pool, {
      email: 'suspended@audiohub.test',
      password: 'Password123!',
      subscription_status: 'suspended',
      subscription_expires_at: new Date(Date.now() + 10 * 86400 * 1000),
    });

    const expiredRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: {
        email: 'expired@audiohub.test',
        password: 'Password123!',
        machine_id_hash: MACHINE_A,
        device_name: 'PC-1',
      },
    });
    expect(expiredRes.statusCode).toBe(403);
    expect(expiredRes.json().error.code).toBe('SUBSCRIPTION_EXPIRED');

    const suspendedRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: {
        email: 'suspended@audiohub.test',
        password: 'Password123!',
        machine_id_hash: MACHINE_A,
        device_name: 'PC-1',
      },
    });
    expect(suspendedRes.statusCode).toBe(403);
    expect(suspendedRes.json().error.code).toBe('SUBSCRIPTION_SUSPENDED');
  });

  it('limita exp del JWT a min(now + 7d, subscription_expires_at)', async () => {
    const { app, pool } = await createTestContext();

    // Caso 1: suscripción expira en 2 días (< 7 días de gracia)
    const twoDaysMs = 2 * 86400 * 1000;
    await seedUser(pool, {
      email: 'short@audiohub.test',
      password: 'Password123!',
      subscription_status: 'active',
      subscription_expires_at: new Date(Date.now() + twoDaysMs),
    });

    const shortRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: {
        email: 'short@audiohub.test',
        password: 'Password123!',
        machine_id_hash: MACHINE_A,
        device_name: 'PC-Short',
      },
    });
    expect(shortRes.statusCode).toBe(200);
    const shortBody = shortRes.json();
    const shortClaims = decodeJwt(shortBody.token);
    expect(shortClaims.exp! - shortClaims.iat!).toBeLessThanOrEqual(2 * 86400 + 2);
    expect(shortClaims.exp! - shortClaims.iat!).toBeGreaterThanOrEqual(2 * 86400 - 5);

    // Caso 2: suscripción expira en 30 días (> 7 días de gracia)
    const thirtyDaysMs = 30 * 86400 * 1000;
    await seedUser(pool, {
      email: 'long@audiohub.test',
      password: 'Password123!',
      subscription_status: 'active',
      subscription_expires_at: new Date(Date.now() + thirtyDaysMs),
    });

    const longRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: {
        email: 'long@audiohub.test',
        password: 'Password123!',
        machine_id_hash: MACHINE_A,
        device_name: 'PC-Long',
      },
    });
    expect(longRes.statusCode).toBe(200);
    const longBody = longRes.json();
    const longClaims = decodeJwt(longBody.token);
    expect(longClaims.exp! - longClaims.iat!).toBe(7 * 86400);
  });

  it('aplica rate limiting de máximo 5 intentos de login por minuto por IP', async () => {
    const { app, pool } = await createTestContext();
    await seedUser(pool, {
      email: 'rate@audiohub.test',
      password: 'Password123!',
    });

    for (let i = 0; i < 5; i++) {
      const res = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/login',
        payload: {
          email: 'rate@audiohub.test',
          password: 'WrongPassword!',
          machine_id_hash: MACHINE_A,
          device_name: 'PC-1',
        },
      });
      expect(res.statusCode).toBe(401);
    }

    const sixth = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: {
        email: 'rate@audiohub.test',
        password: 'WrongPassword!',
        machine_id_hash: MACHINE_A,
        device_name: 'PC-1',
      },
    });
    expect(sixth.statusCode).toBe(429);
    expect(sixth.json().error.code).toBe('RATE_LIMIT_EXCEEDED');
  });
});
