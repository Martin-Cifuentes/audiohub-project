import { z } from 'zod';

export const listPluginsQuerySchema = z.object({
  category: z.string().trim().min(1).max(60).optional(),
  search: z.string().trim().min(1).max(150).optional(),
  tag: z.string().trim().min(1).max(60).optional(),
});

export const pluginIdParamsSchema = z.object({
  id: z.string().uuid(),
});

export const downloadPluginQuerySchema = z.object({
  os: z.enum(['windows', 'macos']),
});

export const activatePluginBodySchema = z
  .object({
    installed_version: z.string().trim().min(1).max(30).optional(),
  })
  .optional()
  .default({});

const sha256OptionalSchema = z
  .string()
  .regex(/^[0-9a-fA-F]{64}$/, 'sha256 debe tener 64 caracteres hexadecimales')
  .transform((v) => v.toLowerCase())
  .nullable()
  .optional();

export const createPluginBodySchema = z.object({
  slug: z
    .string()
    .trim()
    .min(2)
    .max(100)
    .regex(/^[a-z0-9-]+$/, 'slug solo permite minúsculas, números y guiones'),
  name: z.string().trim().min(1).max(150),
  category: z.string().trim().min(1).max(60),
  tags: z.array(z.string().trim().min(1).max(40)).max(20).optional().default([]),
  description: z.string().trim().min(1).max(2000),
  version: z.string().trim().min(1).max(30),
  image_url: z.string().trim().url().max(2048),
  r2_key_windows: z.string().trim().min(1).max(512).nullable().optional(),
  r2_key_macos: z.string().trim().min(1).max(512).nullable().optional(),
  bundle_name_vst3: z.string().trim().min(1).max(150),
  bundle_name_au: z.string().trim().min(1).max(150).nullable().optional(),
  file_size_win_bytes: z.coerce.number().int().positive().nullable().optional(),
  file_size_mac_bytes: z.coerce.number().int().positive().nullable().optional(),
  sha256_win: sha256OptionalSchema,
  sha256_mac: sha256OptionalSchema,
  is_published: z.boolean().optional().default(true),
});

export const updatePluginBodySchema = createPluginBodySchema
  .partial()
  .refine((data) => Object.keys(data).length > 0, {
    message: 'Debe proporcionar al menos un campo para actualizar.',
  });

export const deletePluginQuerySchema = z.object({
  hard: z
    .enum(['true', 'false'])
    .optional()
    .default('false')
    .transform((v) => v === 'true'),
});

export type ListPluginsQuery = z.infer<typeof listPluginsQuerySchema>;
export type DownloadPluginQuery = z.infer<typeof downloadPluginQuerySchema>;
export type CreatePluginBody = z.infer<typeof createPluginBodySchema>;
export type UpdatePluginBody = z.infer<typeof updatePluginBodySchema>;
