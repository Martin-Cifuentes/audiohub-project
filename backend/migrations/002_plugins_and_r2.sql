-- AudioHub — Fase 2.1: Catálogo de Plugins, Cloudflare R2 y Lista Blanca por Usuario
-- Migración 002: tablas plugins y user_active_plugins, índices y trigger updated_at

CREATE TABLE IF NOT EXISTS plugins (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  slug VARCHAR(100) UNIQUE NOT NULL,
  name VARCHAR(150) NOT NULL,
  category VARCHAR(60) NOT NULL,
  tags TEXT[] NOT NULL DEFAULT '{}',
  description TEXT NOT NULL,
  version VARCHAR(30) NOT NULL,
  image_url TEXT NOT NULL,
  r2_key_windows TEXT NULL,
  r2_key_macos TEXT NULL,
  bundle_name_vst3 VARCHAR(150) NOT NULL,
  bundle_name_au VARCHAR(150) NULL,
  file_size_win_bytes BIGINT NULL,
  file_size_mac_bytes BIGINT NULL,
  sha256_win VARCHAR(64) NULL,
  sha256_mac VARCHAR(64) NULL,
  is_published BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_plugins_published_category
  ON plugins (is_published, category);

CREATE INDEX IF NOT EXISTS idx_plugins_tags_gin
  ON plugins USING GIN (tags);

DROP TRIGGER IF EXISTS trg_plugins_set_updated_at ON plugins;
CREATE TRIGGER trg_plugins_set_updated_at
  BEFORE UPDATE ON plugins
  FOR EACH ROW
  EXECUTE FUNCTION set_updated_at();

-- Lista blanca persistente de plugins activos por usuario
CREATE TABLE IF NOT EXISTS user_active_plugins (
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  plugin_id UUID NOT NULL REFERENCES plugins(id) ON DELETE CASCADE,
  installed_version VARCHAR(30) NOT NULL,
  activated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (user_id, plugin_id)
);

CREATE INDEX IF NOT EXISTS idx_user_active_plugins_plugin
  ON user_active_plugins (plugin_id);
