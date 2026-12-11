import { z } from 'zod';

export const signupBodySchema = z.object({
  email: z.string().trim().email().max(255).transform((v) => v.toLowerCase()),
  password: z.string().min(8).max(128),
});

export const loginBodySchema = z.object({
  email: z.string().trim().email().max(255).transform((v) => v.toLowerCase()),
  password: z.string().min(1).max(128),
  machine_id_hash: z
    .string()
    .regex(/^[0-9a-fA-F]{64}$/, 'machine_id_hash debe ser un SHA-256 hex de 64 caracteres')
    .transform((v) => v.toLowerCase()),
  device_name: z.string().trim().min(1).max(120),
  force_unlink: z.boolean().optional().default(false),
});

export const heartbeatBodySchema = z
  .object({
    clock_tamper_detected: z.boolean().optional().default(false),
  })
  .optional()
  .default({});

export type SignupBody = z.infer<typeof signupBodySchema>;
export type LoginBody = z.infer<typeof loginBodySchema>;
export type HeartbeatBody = z.infer<typeof heartbeatBodySchema>;
