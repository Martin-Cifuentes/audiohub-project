import { describe, expect, it } from 'vitest';
import { createTestContext, generateTotpToken, seedUser } from './setup.js';

const MACHINE_A = 'a'.repeat(64);
const SHA_WIN = '1'.repeat(64);

describe('Plugins Catalog, R2 Presigned URLs & Admin CRUD (Fase 2.1)', () => {
  async function loginUserAndAdmin() {
    const ctx = await createTestContext({ LOGIN_RATE_LIMIT_MAX: 20 });
    const { user } = await seedUser(ctx.pool, {
      email: 'producer@audiohub.test',
      password: 'Password123!',
    });
    const { user: admin, totpSecret } = await seedUser(ctx.pool, {
      email: 'admin@audiohub.test',
      password: 'AdminPassword123!',
      role: 'admin',
    });

    const userLogin = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: {
        email: user.email,
        password: 'Password123!',
        machine_id_hash: MACHINE_A,
        device_name: 'Studio-PC',
      },
    });
    const userToken = userLogin.json().token as string;

    const adminLogin = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/admin/login',
      payload: {
        email: admin.email,
        password: 'AdminPassword123!',
        totp_code: generateTotpToken(totpSecret!, admin.email),
      },
    });
    const adminToken = adminLogin.json().token as string;

    return { ...ctx, user, admin, userToken, adminToken };
  }

  it('permite CRUD admin con RBAC estricto y oculta plugins no publicados al usuario', async () => {
    const { app, pool, userToken, adminToken } = await loginUserAndAdmin();

    // Usuario normal recibe 403 al intentar crear plugin
    const forbidden = await app.inject({
      method: 'POST',
      url: '/api/v1/admin/plugins',
      headers: { authorization: `Bearer ${userToken}` },
      payload: {
        slug: 'mi-eq',
        name: 'Mi EQ',
        category: 'EQ',
        description: 'Ecualizador paramétrico',
        version: '1.0.0',
        image_url: 'https://assets.example.com/mi-eq.webp',
        bundle_name_vst3: 'MiEQ.vst3',
      },
    });
    expect(forbidden.statusCode).toBe(403);

    // Admin crea plugin publicado
    const createRes = await app.inject({
      method: 'POST',
      url: '/api/v1/admin/plugins',
      headers: { authorization: `Bearer ${adminToken}` },
      payload: {
        slug: 'mi-eq',
        name: 'Mi EQ',
        category: 'EQ',
        tags: ['mixing', 'mastering'],
        description: 'Ecualizador paramétrico dinámico',
        version: '1.0.0',
        image_url: 'https://assets.example.com/mi-eq.webp',
        r2_key_windows: 'binaries/mi-eq/1.0.0/windows/mi-eq_win.zip',
        r2_key_macos: 'binaries/mi-eq/1.0.0/macos/mi-eq_mac.zip',
        bundle_name_vst3: 'MiEQ.vst3',
        bundle_name_au: 'MiEQ.component',
        sha256_win: SHA_WIN,
        is_published: true,
      },
    });
    expect(createRes.statusCode).toBe(201);
    const pluginId = createRes.json().plugin.id as string;

    // Slug duplicado -> 409
    const dupRes = await app.inject({
      method: 'POST',
      url: '/api/v1/admin/plugins',
      headers: { authorization: `Bearer ${adminToken}` },
      payload: {
        slug: 'mi-eq',
        name: 'Mi EQ 2',
        category: 'EQ',
        description: 'Duplicado',
        version: '1.0.0',
        image_url: 'https://assets.example.com/mi-eq2.webp',
        bundle_name_vst3: 'MiEQ2.vst3',
      },
    });
    expect(dupRes.statusCode).toBe(409);

    // Admin actualiza versión
    const patchRes = await app.inject({
      method: 'PATCH',
      url: `/api/v1/admin/plugins/${pluginId}`,
      headers: { authorization: `Bearer ${adminToken}` },
      payload: { version: '1.1.0' },
    });
    expect(patchRes.statusCode).toBe(200);
    expect(patchRes.json().plugin.version).toBe('1.1.0');

    // Soft-delete (despublicar) oculta al usuario pero permanece para admin
    const delRes = await app.inject({
      method: 'DELETE',
      url: `/api/v1/admin/plugins/${pluginId}`,
      headers: { authorization: `Bearer ${adminToken}` },
    });
    expect(delRes.statusCode).toBe(200);

    const userList = await app.inject({
      method: 'GET',
      url: '/api/v1/plugins',
      headers: { authorization: `Bearer ${userToken}` },
    });
    expect(userList.json().items).toHaveLength(0);

    const adminList = await app.inject({
      method: 'GET',
      url: '/api/v1/admin/plugins',
      headers: { authorization: `Bearer ${adminToken}` },
    });
    expect(adminList.json().items).toHaveLength(1);
    expect(adminList.json().items[0].is_published).toBe(false);

    const actions = pool.auditLogs.map((l) => l.action);
    expect(actions).toContain('ADMIN_CREATE_PLUGIN');
    expect(actions).toContain('ADMIN_UPDATE_PLUGIN');
    expect(actions).toContain('ADMIN_UNPUBLISH_PLUGIN');
  });

  it('filtra catálogo y sincroniza lista blanca (activate / deactivate)', async () => {
    const { app, userToken, adminToken } = await loginUserAndAdmin();

    const p1 = (
      await app.inject({
        method: 'POST',
        url: '/api/v1/admin/plugins',
        headers: { authorization: `Bearer ${adminToken}` },
        payload: {
          slug: 'tape-sat',
          name: 'Tape Warmth',
          category: 'Saturation',
          tags: ['analog', 'mixing'],
          description: 'Saturación de cinta analógica',
          version: '1.0.0',
          image_url: 'https://assets.example.com/tape.webp',
          r2_key_windows: 'binaries/tape-sat/1.0.0/windows/tape-sat_win.zip',
          bundle_name_vst3: 'TapeWarmth.vst3',
        },
      })
    ).json().plugin;

    await app.inject({
      method: 'POST',
      url: '/api/v1/admin/plugins',
      headers: { authorization: `Bearer ${adminToken}` },
      payload: {
        slug: 'clean-eq',
        name: 'Clean EQ',
        category: 'EQ',
        tags: ['mastering'],
        description: 'EQ transparente',
        version: '2.0.0',
        image_url: 'https://assets.example.com/clean.webp',
        bundle_name_vst3: 'CleanEQ.vst3',
      },
    });

    // Activar Tape Warmth
    const actRes = await app.inject({
      method: 'POST',
      url: `/api/v1/plugins/${p1.id}/activate`,
      headers: { authorization: `Bearer ${userToken}` },
      payload: { installed_version: '1.0.0' },
    });
    expect(actRes.statusCode).toBe(200);
    expect(actRes.json().active).toBe(true);

    // Filtrar por tag y comprobar is_active
    const filtered = await app.inject({
      method: 'GET',
      url: '/api/v1/plugins?category=Saturation&tag=analog&search=cinta',
      headers: { authorization: `Bearer ${userToken}` },
    });
    expect(filtered.statusCode).toBe(200);
    expect(filtered.json().items).toHaveLength(1);
    expect(filtered.json().items[0].slug).toBe('tape-sat');
    expect(filtered.json().items[0].is_active).toBe(true);
    expect(filtered.json().items[0].installed_version).toBe('1.0.0');

    // Desactivar
    const deactRes = await app.inject({
      method: 'DELETE',
      url: `/api/v1/plugins/${p1.id}/activate`,
      headers: { authorization: `Bearer ${userToken}` },
    });
    expect(deactRes.statusCode).toBe(200);
    expect(deactRes.json().active).toBe(false);
  });

  it('genera Presigned URL, valida suscripción activa y aplica rate limit 10/min por usuario', async () => {
    const { app, pool, user, userToken, adminToken } = await loginUserAndAdmin();

    const plugin = (
      await app.inject({
        method: 'POST',
        url: '/api/v1/admin/plugins',
        headers: { authorization: `Bearer ${adminToken}` },
        payload: {
          slug: 'bus-comp',
          name: 'Bus Comp',
          category: 'Compressor',
          description: 'Compresor VCA',
          version: '1.2.0',
          image_url: 'https://assets.example.com/comp.webp',
          r2_key_windows: 'binaries/bus-comp/1.2.0/windows/bus-comp_win.zip',
          bundle_name_vst3: 'BusComp.vst3',
          sha256_win: SHA_WIN,
        },
      })
    ).json().plugin;

    // Binario de macOS no existe -> 404 BINARY_NOT_AVAILABLE
    const macMissing = await app.inject({
      method: 'GET',
      url: `/api/v1/plugins/${plugin.id}/download?os=macos`,
      headers: { authorization: `Bearer ${userToken}` },
    });
    expect(macMissing.statusCode).toBe(404);
    expect(macMissing.json().error.code).toBe('BINARY_NOT_AVAILABLE');

    // Descarga Windows OK + audit log
    const dlOk = await app.inject({
      method: 'GET',
      url: `/api/v1/plugins/${plugin.id}/download?os=windows`,
      headers: { authorization: `Bearer ${userToken}` },
    });
    expect(dlOk.statusCode).toBe(200);
    const body = dlOk.json();
    expect(body.download_url).toContain('binaries/bus-comp/1.2.0/windows/bus-comp_win.zip');
    expect(body.sha256_checksum).toBe(SHA_WIN);
    expect(body.expires_in_seconds).toBe(300);
    expect(pool.auditLogs.some((a) => a.action === 'PLUGIN_DOWNLOAD_URL')).toBe(true);

    // Completamos hasta 10 solicitudes permitidas (ya hicimos 2 arriba)
    for (let i = 0; i < 8; i++) {
      const r = await app.inject({
        method: 'GET',
        url: `/api/v1/plugins/${plugin.id}/download?os=windows`,
        headers: { authorization: `Bearer ${userToken}` },
      });
      expect(r.statusCode).toBe(200);
    }

    // Solicitud #11 en menos de 1 minuto -> 429 RATE_LIMIT_EXCEEDED
    const eleventh = await app.inject({
      method: 'GET',
      url: `/api/v1/plugins/${plugin.id}/download?os=windows`,
      headers: { authorization: `Bearer ${userToken}` },
    });
    expect(eleventh.statusCode).toBe(429);
    expect(eleventh.json().error.code).toBe('RATE_LIMIT_EXCEEDED');

    // Otro usuario con suscripción expirada recibe 403 SUBSCRIPTION_EXPIRED (sin compartir rate limit)
    const { user: expiredUser } = await seedUser(pool, {
      email: 'expired-dl@audiohub.test',
      password: 'Password123!',
      subscription_status: 'active',
      subscription_expires_at: new Date(Date.now() + 60_000),
    });
    const expLogin = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: {
        email: expiredUser.email,
        password: 'Password123!',
        machine_id_hash: 'b'.repeat(64),
        device_name: 'PC-Exp',
      },
    });
    const expToken = expLogin.json().token as string;
    // Simular vencimiento tras login
    const dbExpUser = pool.users.find((u) => u.id === expiredUser.id)!;
    dbExpUser.subscription_expires_at = new Date(Date.now() - 1000);

    const expDl = await app.inject({
      method: 'GET',
      url: `/api/v1/plugins/${plugin.id}/download?os=windows`,
      headers: { authorization: `Bearer ${expToken}` },
    });
    expect(expDl.statusCode).toBe(403);
    expect(expDl.json().error.code).toBe('SUBSCRIPTION_EXPIRED');

    // Confirmar que user.id sigue distinto de expiredUser.id
    expect(user.id).not.toBe(expiredUser.id);
  });
});
