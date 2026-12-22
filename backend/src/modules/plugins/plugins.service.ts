import { type DbPool, withTransaction } from '../../db/pool.js';
import { AppError } from '../../errors/AppError.js';
import { recordAuditLog } from '../../security/audit.js';
import type { UserTokenClaims } from '../../security/jwt.js';
import type { PresignedUrlProvider } from '../../storage/r2.js';
import type {
  CreatePluginBody,
  ListPluginsQuery,
  UpdatePluginBody,
} from './plugins.schemas.js';

interface PluginRow {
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
  file_size_win_bytes: string | number | null;
  file_size_mac_bytes: string | number | null;
  sha256_win: string | null;
  sha256_mac: string | null;
  is_published: boolean;
  created_at: Date;
  updated_at: Date;
  installed_version?: string | null;
  activated_at?: Date | null;
}

function mapPluginForUser(r: PluginRow) {
  return {
    id: r.id,
    slug: r.slug,
    name: r.name,
    category: r.category,
    tags: r.tags ?? [],
    description: r.description,
    version: r.version,
    image_url: r.image_url,
    bundle_name_vst3: r.bundle_name_vst3,
    bundle_name_au: r.bundle_name_au,
    has_windows: Boolean(r.r2_key_windows),
    has_macos: Boolean(r.r2_key_macos),
    file_size_win_bytes:
      r.file_size_win_bytes !== null ? Number(r.file_size_win_bytes) : null,
    file_size_mac_bytes:
      r.file_size_mac_bytes !== null ? Number(r.file_size_mac_bytes) : null,
    is_active: Boolean(r.installed_version),
    installed_version: r.installed_version ?? null,
    activated_at: r.activated_at ? r.activated_at.toISOString() : null,
  };
}

function mapPluginForAdmin(r: PluginRow) {
  return {
    id: r.id,
    slug: r.slug,
    name: r.name,
    category: r.category,
    tags: r.tags ?? [],
    description: r.description,
    version: r.version,
    image_url: r.image_url,
    r2_key_windows: r.r2_key_windows,
    r2_key_macos: r.r2_key_macos,
    bundle_name_vst3: r.bundle_name_vst3,
    bundle_name_au: r.bundle_name_au,
    file_size_win_bytes:
      r.file_size_win_bytes !== null ? Number(r.file_size_win_bytes) : null,
    file_size_mac_bytes:
      r.file_size_mac_bytes !== null ? Number(r.file_size_mac_bytes) : null,
    sha256_win: r.sha256_win,
    sha256_mac: r.sha256_mac,
    is_published: r.is_published,
    created_at: r.created_at.toISOString(),
    updated_at: r.updated_at.toISOString(),
  };
}

export class PluginsService {
  constructor(
    private readonly pool: DbPool,
    private readonly r2: PresignedUrlProvider
  ) {}

  async listPublishedForUser(userId: string, query: ListPluginsQuery) {
    const params: unknown[] = [userId];
    const conditions: string[] = ['p.is_published = TRUE'];

    if (query.category) {
      params.push(query.category.toLowerCase());
      conditions.push(`LOWER(p.category) = $${params.length}`);
    }

    if (query.tag) {
      params.push(query.tag.toLowerCase());
      conditions.push(
        `EXISTS (SELECT 1 FROM unnest(p.tags) AS t WHERE LOWER(t) = $${params.length})`
      );
    }

    if (query.search) {
      params.push(`%${query.search.toLowerCase()}%`);
      conditions.push(
        `(LOWER(p.name) LIKE $${params.length} OR LOWER(p.description) LIKE $${params.length})`
      );
    }

    const res = await this.pool.query<PluginRow>(
      `
      SELECT
        p.id, p.slug, p.name, p.category, p.tags, p.description, p.version,
        p.image_url, p.r2_key_windows, p.r2_key_macos, p.bundle_name_vst3,
        p.bundle_name_au, p.file_size_win_bytes, p.file_size_mac_bytes,
        p.sha256_win, p.sha256_mac, p.is_published, p.created_at, p.updated_at,
        uap.installed_version, uap.activated_at
      FROM plugins p
      LEFT JOIN user_active_plugins uap
        ON uap.plugin_id = p.id AND uap.user_id = $1
      WHERE ${conditions.join(' AND ')}
      ORDER BY p.name ASC
      `,
      params
    );

    return { items: res.rows.map(mapPluginForUser) };
  }

  async listAllForAdmin() {
    const res = await this.pool.query<PluginRow>(
      `
      SELECT
        id, slug, name, category, tags, description, version,
        image_url, r2_key_windows, r2_key_macos, bundle_name_vst3,
        bundle_name_au, file_size_win_bytes, file_size_mac_bytes,
        sha256_win, sha256_mac, is_published, created_at, updated_at
      FROM plugins
      ORDER BY created_at DESC
      `
    );

    return { items: res.rows.map(mapPluginForAdmin) };
  }

  async getDownloadUrl(
    claims: UserTokenClaims,
    pluginId: string,
    os: 'windows' | 'macos'
  ) {
    const userRes = await this.pool.query<{
      subscription_status: string;
      subscription_expires_at: Date | null;
    }>(
      `
      SELECT subscription_status, subscription_expires_at
      FROM users
      WHERE id = $1
      `,
      [claims.sub]
    );

    if (userRes.rowCount === 0) {
      throw new AppError(401, 'SESSION_REVOKED', 'Usuario no encontrado.');
    }

    const user = userRes.rows[0];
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

    const pluginRes = await this.pool.query<PluginRow>(
      `
      SELECT
        id, slug, name, category, tags, description, version,
        image_url, r2_key_windows, r2_key_macos, bundle_name_vst3,
        bundle_name_au, file_size_win_bytes, file_size_mac_bytes,
        sha256_win, sha256_mac, is_published, created_at, updated_at
      FROM plugins
      WHERE id = $1 AND is_published = TRUE
      `,
      [pluginId]
    );

    if (pluginRes.rowCount === 0) {
      throw new AppError(404, 'PLUGIN_NOT_FOUND', 'Plugin no encontrado.');
    }

    const plugin = pluginRes.rows[0];
    const objectKey =
      os === 'windows' ? plugin.r2_key_windows : plugin.r2_key_macos;
    const sha256Checksum =
      os === 'windows' ? plugin.sha256_win : plugin.sha256_mac;

    if (!objectKey) {
      throw new AppError(
        404,
        'BINARY_NOT_AVAILABLE',
        `Este plugin no tiene binario disponible para ${os}.`
      );
    }

    const downloadUrl = await this.r2.getDownloadUrl(objectKey);

    await recordAuditLog(this.pool, {
      actorId: claims.sub,
      action: 'PLUGIN_DOWNLOAD_URL',
      targetUserId: claims.sub,
      metadata: {
        plugin_id: plugin.id,
        slug: plugin.slug,
        version: plugin.version,
        os,
        machine_id_hash: claims.mid,
      },
    });

    return {
      download_url: downloadUrl,
      version: plugin.version,
      bundle_name_vst3: plugin.bundle_name_vst3,
      bundle_name_au: os === 'macos' ? plugin.bundle_name_au : null,
      sha256_checksum: sha256Checksum,
      expires_in_seconds: this.r2.ttlSeconds,
    };
  }

  async activatePlugin(
    userId: string,
    pluginId: string,
    installedVersion?: string
  ) {
    return withTransaction(this.pool, async (tx) => {
      const pluginRes = await tx.query<{ id: string; version: string; slug: string }>(
        `SELECT id, version, slug FROM plugins WHERE id = $1 AND is_published = TRUE`,
        [pluginId]
      );
      if (pluginRes.rowCount === 0) {
        throw new AppError(404, 'PLUGIN_NOT_FOUND', 'Plugin no encontrado.');
      }

      const plugin = pluginRes.rows[0];
      const versionToStore = installedVersion ?? plugin.version;

      await tx.query(
        `
        INSERT INTO user_active_plugins (user_id, plugin_id, installed_version, activated_at)
        VALUES ($1, $2, $3, NOW())
        ON CONFLICT (user_id, plugin_id)
        DO UPDATE SET installed_version = EXCLUDED.installed_version, activated_at = NOW()
        `,
        [userId, pluginId, versionToStore]
      );

      await recordAuditLog(tx, {
        actorId: userId,
        action: 'PLUGIN_ACTIVATE',
        targetUserId: userId,
        metadata: {
          plugin_id: pluginId,
          slug: plugin.slug,
          installed_version: versionToStore,
        },
      });

      return { active: true, plugin_id: pluginId, installed_version: versionToStore };
    });
  }

  async deactivatePlugin(userId: string, pluginId: string) {
    return withTransaction(this.pool, async (tx) => {
      const delRes = await tx.query<{ plugin_id: string }>(
        `
        DELETE FROM user_active_plugins
        WHERE user_id = $1 AND plugin_id = $2
        RETURNING plugin_id
        `,
        [userId, pluginId]
      );

      if (delRes.rowCount && delRes.rowCount > 0) {
        await recordAuditLog(tx, {
          actorId: userId,
          action: 'PLUGIN_DEACTIVATE',
          targetUserId: userId,
          metadata: { plugin_id: pluginId },
        });
      }

      return { active: false, plugin_id: pluginId };
    });
  }

  async createPlugin(adminId: string, input: CreatePluginBody) {
    return withTransaction(this.pool, async (tx) => {
      const dup = await tx.query<{ id: string }>(
        `SELECT id FROM plugins WHERE slug = $1`,
        [input.slug]
      );
      if (dup.rowCount && dup.rowCount > 0) {
        throw new AppError(409, 'SLUG_EXISTS', 'Ya existe un plugin con ese slug.');
      }

      const res = await tx.query<PluginRow>(
        `
        INSERT INTO plugins (
          slug, name, category, tags, description, version, image_url,
          r2_key_windows, r2_key_macos, bundle_name_vst3, bundle_name_au,
          file_size_win_bytes, file_size_mac_bytes, sha256_win, sha256_mac,
          is_published
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
        RETURNING
          id, slug, name, category, tags, description, version,
          image_url, r2_key_windows, r2_key_macos, bundle_name_vst3,
          bundle_name_au, file_size_win_bytes, file_size_mac_bytes,
          sha256_win, sha256_mac, is_published, created_at, updated_at
        `,
        [
          input.slug,
          input.name,
          input.category,
          input.tags,
          input.description,
          input.version,
          input.image_url,
          input.r2_key_windows ?? null,
          input.r2_key_macos ?? null,
          input.bundle_name_vst3,
          input.bundle_name_au ?? null,
          input.file_size_win_bytes ?? null,
          input.file_size_mac_bytes ?? null,
          input.sha256_win ?? null,
          input.sha256_mac ?? null,
          input.is_published,
        ]
      );

      const plugin = res.rows[0];
      await recordAuditLog(tx, {
        actorId: adminId,
        action: 'ADMIN_CREATE_PLUGIN',
        metadata: { plugin_id: plugin.id, slug: plugin.slug, version: plugin.version },
      });

      return { plugin: mapPluginForAdmin(plugin) };
    });
  }

  async updatePlugin(adminId: string, pluginId: string, input: UpdatePluginBody) {
    return withTransaction(this.pool, async (tx) => {
      const existingRes = await tx.query<PluginRow>(
        `
        SELECT
          id, slug, name, category, tags, description, version,
          image_url, r2_key_windows, r2_key_macos, bundle_name_vst3,
          bundle_name_au, file_size_win_bytes, file_size_mac_bytes,
          sha256_win, sha256_mac, is_published, created_at, updated_at
        FROM plugins
        WHERE id = $1
        FOR UPDATE
        `,
        [pluginId]
      );
      if (existingRes.rowCount === 0) {
        throw new AppError(404, 'PLUGIN_NOT_FOUND', 'Plugin no encontrado.');
      }

      const current = existingRes.rows[0];
      const nextSlug = input.slug ?? current.slug;

      if (nextSlug !== current.slug) {
        const dup = await tx.query<{ id: string }>(
          `SELECT id FROM plugins WHERE slug = $1`,
          [nextSlug]
        );
        if (dup.rowCount && dup.rowCount > 0) {
          throw new AppError(409, 'SLUG_EXISTS', 'Ya existe un plugin con ese slug.');
        }
      }

      const updatedRes = await tx.query<PluginRow>(
        `
        UPDATE plugins
        SET
          slug = $2,
          name = $3,
          category = $4,
          tags = $5,
          description = $6,
          version = $7,
          image_url = $8,
          r2_key_windows = $9,
          r2_key_macos = $10,
          bundle_name_vst3 = $11,
          bundle_name_au = $12,
          file_size_win_bytes = $13,
          file_size_mac_bytes = $14,
          sha256_win = $15,
          sha256_mac = $16,
          is_published = $17
        WHERE id = $1
        RETURNING
          id, slug, name, category, tags, description, version,
          image_url, r2_key_windows, r2_key_macos, bundle_name_vst3,
          bundle_name_au, file_size_win_bytes, file_size_mac_bytes,
          sha256_win, sha256_mac, is_published, created_at, updated_at
        `,
        [
          pluginId,
          nextSlug,
          input.name ?? current.name,
          input.category ?? current.category,
          input.tags ?? current.tags,
          input.description ?? current.description,
          input.version ?? current.version,
          input.image_url ?? current.image_url,
          input.r2_key_windows !== undefined
            ? input.r2_key_windows
            : current.r2_key_windows,
          input.r2_key_macos !== undefined
            ? input.r2_key_macos
            : current.r2_key_macos,
          input.bundle_name_vst3 ?? current.bundle_name_vst3,
          input.bundle_name_au !== undefined
            ? input.bundle_name_au
            : current.bundle_name_au,
          input.file_size_win_bytes !== undefined
            ? input.file_size_win_bytes
            : current.file_size_win_bytes,
          input.file_size_mac_bytes !== undefined
            ? input.file_size_mac_bytes
            : current.file_size_mac_bytes,
          input.sha256_win !== undefined ? input.sha256_win : current.sha256_win,
          input.sha256_mac !== undefined ? input.sha256_mac : current.sha256_mac,
          input.is_published ?? current.is_published,
        ]
      );

      const plugin = updatedRes.rows[0];
      await recordAuditLog(tx, {
        actorId: adminId,
        action: 'ADMIN_UPDATE_PLUGIN',
        metadata: { plugin_id: plugin.id, slug: plugin.slug, version: plugin.version },
      });

      return { plugin: mapPluginForAdmin(plugin) };
    });
  }

  async deletePlugin(adminId: string, pluginId: string, hard: boolean) {
    return withTransaction(this.pool, async (tx) => {
      const existingRes = await tx.query<{ id: string; slug: string }>(
        `SELECT id, slug FROM plugins WHERE id = $1`,
        [pluginId]
      );
      if (existingRes.rowCount === 0) {
        throw new AppError(404, 'PLUGIN_NOT_FOUND', 'Plugin no encontrado.');
      }

      const plugin = existingRes.rows[0];
      if (hard) {
        await tx.query(`DELETE FROM plugins WHERE id = $1`, [pluginId]);
      } else {
        await tx.query(
          `UPDATE plugins SET is_published = FALSE WHERE id = $1`,
          [pluginId]
        );
      }

      await recordAuditLog(tx, {
        actorId: adminId,
        action: hard ? 'ADMIN_DELETE_PLUGIN' : 'ADMIN_UNPUBLISH_PLUGIN',
        metadata: { plugin_id: plugin.id, slug: plugin.slug, hard },
      });

      return { deleted: true, hard, id: pluginId };
    });
  }
}
