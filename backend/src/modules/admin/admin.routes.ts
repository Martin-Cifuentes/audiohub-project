import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import type { AppEnv } from '../../config/env.js';
import {
  adminLoginBodySchema,
  adminUsersQuerySchema,
  updateSubscriptionBodySchema,
  userIdParamsSchema,
} from './admin.schemas.js';
import type { AdminService } from './admin.service.js';

export function registerAdminRoutes(
  app: FastifyInstance,
  adminService: AdminService,
  requireAdmin: (req: any, reply: any) => Promise<void>,
  env: AppEnv
): void {
  const server = app.withTypeProvider<ZodTypeProvider>();

  server.post(
    '/api/v1/admin/login',
    {
      config: {
        rateLimit: {
          max: env.LOGIN_RATE_LIMIT_MAX,
          timeWindow: env.LOGIN_RATE_LIMIT_WINDOW_MS,
        },
      },
      schema: {
        body: adminLoginBodySchema,
      },
    },
    async (request, reply) => {
      const result = await adminService.login(request.body);
      return reply.status(200).send(result);
    }
  );

  server.get(
    '/api/v1/admin/users',
    {
      preHandler: [requireAdmin],
      schema: {
        querystring: adminUsersQuerySchema,
      },
    },
    async (request, reply) => {
      const result = await adminService.listUsers(request.query);
      return reply.status(200).send(result);
    }
  );

  server.patch(
    '/api/v1/admin/users/:id/subscription',
    {
      preHandler: [requireAdmin],
      schema: {
        params: userIdParamsSchema,
        body: updateSubscriptionBodySchema,
      },
    },
    async (request, reply) => {
      const result = await adminService.updateSubscription(
        request.authAdmin!.sub,
        request.params.id,
        request.body
      );
      return reply.status(200).send(result);
    }
  );

  server.post(
    '/api/v1/admin/users/:id/revoke-session',
    {
      preHandler: [requireAdmin],
      schema: {
        params: userIdParamsSchema,
      },
    },
    async (request, reply) => {
      const result = await adminService.revokeSession(
        request.authAdmin!.sub,
        request.params.id
      );
      return reply.status(200).send(result);
    }
  );
}
