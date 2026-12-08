import { z } from 'zod';

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  HOST: z.string().default('0.0.0.0'),
  PORT: z.coerce.number().int().positive().default(3000),
  LOG_LEVEL: z
    .enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent'])
    .default('info'),

  DATABASE_URL: z.string().min(1, 'DATABASE_URL es obligatoria'),
  DATABASE_SSL: z
    .enum(['true', 'false'])
    .default('false')
    .transform((v) => v === 'true'),

  ED25519_PRIVATE_KEY_PEM: z
    .string()
    .min(1, 'ED25519_PRIVATE_KEY_PEM es obligatoria')
    .transform((v) => v.replace(/\\n/g, '\n')),
  ED25519_PUBLIC_KEY_PEM: z
    .string()
    .min(1, 'ED25519_PUBLIC_KEY_PEM es obligatoria')
    .transform((v) => v.replace(/\\n/g, '\n')),
  JWT_ISSUER: z.string().default('audiohub-auth-core'),
  JWT_AUDIENCE: z.string().default('audiohub-desktop'),

  OFFLINE_GRACE_DAYS: z.coerce.number().int().positive().default(7),
  ADMIN_TOKEN_TTL_SECONDS: z.coerce.number().int().positive().default(28800),
  SIGNUP_TRIAL_DAYS: z.coerce.number().int().min(0).default(0),

  TOTP_ENCRYPTION_KEY: z
    .string()
    .regex(/^[0-9a-fA-F]{64}$/, 'TOTP_ENCRYPTION_KEY debe tener 64 caracteres hexadecimales'),
  TOTP_ISSUER: z.string().default('AudioHub Admin'),

  LOGIN_RATE_LIMIT_MAX: z.coerce.number().int().positive().default(5),
  LOGIN_RATE_LIMIT_WINDOW_MS: z.coerce.number().int().positive().default(60000),
});

export type AppEnv = z.infer<typeof envSchema>;

export function loadEnv(raw: NodeJS.ProcessEnv = process.env): AppEnv {
  return envSchema.parse(raw);
}
