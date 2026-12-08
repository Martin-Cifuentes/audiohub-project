import { describe, expect, it } from 'vitest';
import { createTestContext, seedUser } from './setup.js';

const MACHINE_A = 'a'.repeat(64);
const MACHINE_B = 'b'.repeat(64);

describe('Single Device Enforcement (max_devices = 1)', () => {
  it('bloquea con 403 un segundo dispositivo y permite acceder tras force_unlink o unlink', async () => {
    const { app, pool } = await createTestContext({ LOGIN_RATE_LIMIT_MAX: 20 });
    await seedUser(pool, {
      email: 'single@audiohub.test',
      password: 'Password123!',
    });

    // Login en dispositivo A
    const loginA = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: {
        email: 'single@audiohub.test',
        password: 'Password123!',
        machine_id_hash: MACHINE_A,
        device_name: 'Laptop A',
      },
    });
    expect(loginA.statusCode).toBe(200);
    const tokenA = loginA.json().token;

    // Intento en dispositivo B sin force_unlink -> 403 DEVICE_LIMIT_REACHED
    const loginBBlocked = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: {
        email: 'single@audiohub.test',
        password: 'Password123!',
        machine_id_hash: MACHINE_B,
        device_name: 'Desktop B',
      },
    });
    expect(loginBBlocked.statusCode).toBe(403);
    expect(loginBBlocked.json().error.code).toBe('DEVICE_LIMIT_REACHED');
    expect(loginBBlocked.json().error.details.active_device.device_name).toBe('Laptop A');

    // Login en B con force_unlink=true -> 200 y registra DEVICE_FORCE_UNLINK
    const loginBForced = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: {
        email: 'single@audiohub.test',
        password: 'Password123!',
        machine_id_hash: MACHINE_B,
        device_name: 'Desktop B',
        force_unlink: true,
      },
    });
    expect(loginBForced.statusCode).toBe(200);
    const tokenB = loginBForced.json().token;

    // El token antiguo de A queda invalidado inmediatamente en heartbeat
    const hbA = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/heartbeat',
      headers: { authorization: `Bearer ${tokenA}` },
    });
    expect(hbA.statusCode).toBe(401);

    // El token B funciona y luego se desvincula voluntariamente
    const unlinkB = await app.inject({
      method: 'POST',
      url: '/api/v1/devices/unlink',
      headers: { authorization: `Bearer ${tokenB}` },
    });
    expect(unlinkB.statusCode).toBe(200);

    // Tras desvincular B, A puede volver a entrar sin force_unlink
    const loginAAgain = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: {
        email: 'single@audiohub.test',
        password: 'Password123!',
        machine_id_hash: MACHINE_A,
        device_name: 'Laptop A',
      },
    });
    expect(loginAAgain.statusCode).toBe(200);

    const actions = pool.auditLogs.map((l) => l.action);
    expect(actions).toContain('DEVICE_FORCE_UNLINK');
    expect(actions).toContain('DEVICE_UNLINK');
  });

  it('evita condiciones de carrera en logins concurrentes desde 2 equipos distintos', async () => {
    const { app, pool } = await createTestContext({ LOGIN_RATE_LIMIT_MAX: 20 });
    await seedUser(pool, {
      email: 'race@audiohub.test',
      password: 'Password123!',
    });

    const [res1, res2] = await Promise.all([
      app.inject({
        method: 'POST',
        url: '/api/v1/auth/login',
        payload: {
          email: 'race@audiohub.test',
          password: 'Password123!',
          machine_id_hash: MACHINE_A,
          device_name: 'PC-A',
        },
      }),
      app.inject({
        method: 'POST',
        url: '/api/v1/auth/login',
        payload: {
          email: 'race@audiohub.test',
          password: 'Password123!',
          machine_id_hash: MACHINE_B,
          device_name: 'PC-B',
        },
      }),
    ]);

    const statuses = [res1.statusCode, res2.statusCode].sort();
    expect(statuses).toEqual([200, 403]);
    expect(pool.devices.filter((d) => d.is_active)).toHaveLength(1);
  });
});
