import { useState, type FormEvent } from 'react';
import type { AdminPluginItem, PluginFormPayload } from '../types/admin';

interface PluginModalProps {
  plugin: AdminPluginItem | null;
  loading: boolean;
  onClose: () => void;
  onSave: (payload: PluginFormPayload) => Promise<void>;
}

export function PluginModal({ plugin, loading, onClose, onSave }: PluginModalProps) {
  const [name, setName] = useState(plugin?.name ?? '');
  const [slug, setSlug] = useState(plugin?.slug ?? '');
  const [category, setCategory] = useState(plugin?.category ?? 'EQ');
  const [tagsText, setTagsText] = useState(plugin?.tags.join(', ') ?? '');
  const [version, setVersion] = useState(plugin?.version ?? '1.0.0');
  const [description, setDescription] = useState(plugin?.description ?? '');
  const [imageUrl, setImageUrl] = useState(plugin?.image_url ?? '');
  const [r2Win, setR2Win] = useState(plugin?.r2_key_windows ?? '');
  const [r2Mac, setR2Mac] = useState(plugin?.r2_key_macos ?? '');
  const [bundleVst3, setBundleVst3] = useState(plugin?.bundle_name_vst3 ?? '');
  const [bundleAu, setBundleAu] = useState(plugin?.bundle_name_au ?? '');
  const [isPublished, setIsPublished] = useState(plugin?.is_published ?? true);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    const tags = tagsText
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean);

    await onSave({
      name: name.trim(),
      slug: slug.trim().toLowerCase(),
      category: category.trim(),
      tags,
      description: description.trim(),
      version: version.trim(),
      image_url: imageUrl.trim(),
      r2_key_windows: r2Win.trim() ? r2Win.trim() : null,
      r2_key_macos: r2Mac.trim() ? r2Mac.trim() : null,
      bundle_name_vst3: bundleVst3.trim(),
      bundle_name_au: bundleAu.trim() ? bundleAu.trim() : null,
      is_published: isPublished,
    });
  }

  return (
    <div className="modal-backdrop">
      <div className="modal modal-wide">
        <h2>{plugin ? 'Editar plugin' : 'Nuevo plugin'}</h2>

        <form onSubmit={handleSubmit} className="form">
          <div className="form-grid">
            <label>
              Nombre
              <input
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Mi EQ Pro"
              />
            </label>

            <label>
              Slug (minúsculas, guiones)
              <input
                type="text"
                required
                pattern="[a-z0-9-]+"
                value={slug}
                onChange={(e) => setSlug(e.target.value.toLowerCase())}
                placeholder="mi-eq-pro"
              />
            </label>

            <label>
              Categoría
              <input
                type="text"
                required
                value={category}
                onChange={(e) => setCategory(e.target.value)}
                placeholder="EQ / Compressor / Saturation"
              />
            </label>

            <label>
              Versión
              <input
                type="text"
                required
                value={version}
                onChange={(e) => setVersion(e.target.value)}
                placeholder="1.0.0"
              />
            </label>
          </div>

          <label>
            Tags (separados por coma)
            <input
              type="text"
              value={tagsText}
              onChange={(e) => setTagsText(e.target.value)}
              placeholder="mixing, mastering, dynamic"
            />
          </label>

          <label>
            Descripción
            <textarea
              required
              rows={2}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Descripción breve del plugin"
            />
          </label>

          <label>
            URL de imagen de vista previa
            <input
              type="url"
              required
              value={imageUrl}
              onChange={(e) => setImageUrl(e.target.value)}
              placeholder="https://assets.tudominio.com/images/mi-eq.webp"
            />
          </label>

          <div className="form-grid">
            <label>
              R2 Key Windows (.zip)
              <input
                type="text"
                value={r2Win}
                onChange={(e) => setR2Win(e.target.value)}
                placeholder="binaries/mi-eq/1.0.0/windows/mi-eq_win.zip"
              />
            </label>

            <label>
              R2 Key macOS (.zip)
              <input
                type="text"
                value={r2Mac}
                onChange={(e) => setR2Mac(e.target.value)}
                placeholder="binaries/mi-eq/1.0.0/macos/mi-eq_mac.zip"
              />
            </label>

            <label>
              Bundle VST3
              <input
                type="text"
                required
                value={bundleVst3}
                onChange={(e) => setBundleVst3(e.target.value)}
                placeholder="MiEQ.vst3"
              />
            </label>

            <label>
              Bundle AU (solo macOS, opcional)
              <input
                type="text"
                value={bundleAu}
                onChange={(e) => setBundleAu(e.target.value)}
                placeholder="MiEQ.component"
              />
            </label>
          </div>

          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={isPublished}
              onChange={(e) => setIsPublished(e.target.checked)}
            />
            Publicado en el catálogo de usuarios
          </label>

          <div className="modal-actions">
            <button
              type="button"
              className="btn secondary"
              disabled={loading}
              onClick={onClose}
            >
              Cancelar
            </button>
            <button type="submit" className="btn primary" disabled={loading}>
              {loading ? 'Guardando...' : plugin ? 'Guardar cambios' : 'Crear plugin'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
