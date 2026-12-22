import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import Fastify, { type FastifyInstance } from 'fastify';
import {
  hasZodFastifySchemaValidationErrors,
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import type { AppEnv } from './config/env.js';
import type { DbPool } from './db/pool.js';
import { AppError } from './errors/AppError.js';
import { createRequireAdmin } from './middlewares/requireAdmin.js';
import { createRequireAuth } from './middlewares/requireAuth.js';
import { registerAdminRoutes } from './modules/admin/admin.routes.js';
import { AdminService } from './modules/admin/admin.service.js';
import { registerAuthRoutes } from './modules/auth/auth.routes.js';
import { AuthService } from './modules/auth/auth.service.js';
import { registerDevicesRoutes } from './modules/devices/devices.routes.js';
import { DevicesService } from './modules/devices/devices.service.js';
import { registerPluginsRoutes } from './modules/plugins/plugins.routes.js';
import { PluginsService } from './modules/plugins/plugins.service.js';
import { JwtService } from './security/jwt.js';
import { R2StorageService, type PresignedUrlProvider } from './storage/r2.js';

export async function buildApp(params: {
  env: AppEnv;
  pool: DbPool;
  r2?: PresignedUrlProvider;
  logger?: boolean;
}): Promise<FastifyInstance> {
  const { env, pool } = params;

  const app = Fastify({
    logger:
      params.logger === false
        ? false
        : {
            level: env.LOG_LEVEL,
          },
    trustProxy: true,
  });

  app.setValidatorCompiler(validatorCompiler);
  app.setSerializerCompiler(serializerCompiler);

  await app.register(helmet);
  await app.register(rateLimit, {
    global: false,
  });

  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof AppError) {
      return reply.status(error.statusCode).send({
        error: {
          code: error.code,
          message: error.message,
          ...(error.details ? { details: error.details } : {}),
        },
      });
    }

    if (hasZodFastifySchemaValidationErrors(error)) {
      return reply.status(400).send({
        error: {
          code: 'VALIDATION_ERROR',
          message: 'Datos de entrada inválidos.',
          details: error.validation,
        },
      });
    }

    const fastifyErr = error as { statusCode?: number; code?: string; message?: string };
    if (fastifyErr.statusCode === 429) {
      return reply.status(429).send({
        error: {
          code: 'RATE_LIMIT_EXCEEDED',
          message: 'Demasiados intentos. Intenta nuevamente en unos segundos.',
        },
      });
    }

    app.log.error(error);
    return reply.status(500).send({
      error: {
        code: 'INTERNAL_SERVER_ERROR',
        message: 'Error interno del servidor.',
      },
    });
  });

  app.get('/health', async () => ({ status: 'ok' }));

  const jwtService = new JwtService(
    env.ED25519_PRIVATE_KEY_PEM,
    env.ED25519_PUBLIC_KEY_PEM,
    env.JWT_ISSUER,
    env.JWT_AUDIENCE
  );

  const requireAuth = createRequireAuth(jwtService, pool);
  const requireAdmin = createRequireAdmin(jwtService, pool);

  const authService = new AuthService(pool, jwtService, env);
  const devicesService = new DevicesService(pool);
  const adminService = new AdminService(pool, jwtService, env);
  const r2Service = params.r2 ?? new R2StorageService(env);
  const pluginsService = new PluginsService(pool, r2Service);

  registerAuthRoutes(app, authService, requireAuth, env);
  registerDevicesRoutes(app, devicesService, requireAuth);
  registerAdminRoutes(app, adminService, requireAdmin, env);
  registerPluginsRoutes(app, pluginsService, requireAuth, requireAdmin);

  return app;
}
