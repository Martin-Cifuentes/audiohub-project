import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import type { AppEnv } from '../../config/env.js';
import {
  heartbeatBodySchema,
  loginBodySchema,
  signupBodySchema,
} from './auth.schemas.js';
import type { AuthService } from './auth.service.js';

export function registerAuthRoutes(
  app: FastifyInstance,
  authService: AuthService,
  requireAuth: (req: any, reply: any) => Promise<void>,
  env: AppEnv
): void {
  const server = app.withTypeProvider<ZodTypeProvider>();

  server.post(
    '/api/v1/auth/signup',
    {
      schema: {
        body: signupBodySchema,
      },
    },
    async (request, reply) => {
      const result = await authService.signup(request.body);
      return reply.status(201).send(result);
    }
  );

  server.post(
    '/api/v1/auth/login',
    {
      config: {
        rateLimit: {
          max: env.LOGIN_RATE_LIMIT_MAX,
          timeWindow: env.LOGIN_RATE_LIMIT_WINDOW_MS,
        },
      },
      schema: {
        body: loginBodySchema,
      },
    },
    async (request, reply) => {
      const result = await authService.login(request.body);
      return reply.status(200).send(result);
    }
  );

  server.post(
    '/api/v1/auth/heartbeat',
    {
      preHandler: [requireAuth],
    },
    async (request, reply) => {
      const body = heartbeatBodySchema.parse(request.body ?? {});
      const result = await authService.heartbeat(request.authUser!, body);
      return reply.status(200).send(result);
    }
  );
}
