import { z } from 'zod';

export const adminLoginBodySchema = z.object({
  email: z.string().trim().email().max(255).transform((v) => v.toLowerCase()),
  password: z.string().min(1).max(128),
  totp_code: z.string().regex(/^\d{6}$/, 'totp_code debe ser un código de 6 dígitos'),
});

export const adminUsersQuerySchema = z.object({
  search: z.string().trim().max(255).optional(),
  status: z.enum(['active', 'expired', 'suspended']).optional(),
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20),
});

export const userIdParamsSchema = z.object({
  id: z.string().uuid(),
});

export const updateSubscriptionBodySchema = z
  .object({
    subscription_status: z.enum(['active', 'expired', 'suspended']).optional(),
    subscription_expires_at: z.string().datetime().nullable().optional(),
    max_devices: z.coerce.number().int().min(1).max(10).optional(),
  })
  .refine(
    (data) =>
      data.subscription_status !== undefined ||
      data.subscription_expires_at !== undefined ||
      data.max_devices !== undefined,
    { message: 'Debe proporcionar al menos un campo para actualizar.' }
  );

export type AdminLoginBody = z.infer<typeof adminLoginBodySchema>;
export type AdminUsersQuery = z.infer<typeof adminUsersQuerySchema>;
export type UpdateSubscriptionBody = z.infer<typeof updateSubscriptionBodySchema>;
