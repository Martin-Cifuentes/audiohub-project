import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import {
  activatePluginBodySchema,
  createPluginBodySchema,
  deletePluginQuerySchema,
  downloadPluginQuerySchema,
  listPluginsQuerySchema,
  pluginIdParamsSchema,
  updatePluginBodySchema,
} from './plugins.schemas.js';
import type { PluginsService } from './plugins.service.js';

export function registerPluginsRoutes(
  app: FastifyInstance,
  pluginsService: PluginsService,
  requireAuth: (req: any, reply: any) => Promise<void>,
  requireAdmin: (req: any, reply: any) => Promise<void>
): void {
  const server = app.withTypeProvider<ZodTypeProvider>();

  // --- Endpoints para user-app ---
  server.get(
    '/api/v1/plugins',
    {
      preHandler: [requireAuth],
      schema: {
        querystring: listPluginsQuerySchema,
      },
    },
    async (request, reply) => {
      const result = await pluginsService.listPublishedForUser(
        request.authUser!.sub,
        request.query
      );
      return reply.status(200).send(result);
    }
  );

  server.get(
    '/api/v1/plugins/:id/download',
    {
      preValidation: [requireAuth],
      config: {
        rateLimit: {
          max: 10,
          timeWindow: 60000,
          hook: 'preHandler',
          keyGenerator: (req: any) => req.authUser?.sub ?? req.ip,
        },
      },
      schema: {
        params: pluginIdParamsSchema,
        querystring: downloadPluginQuerySchema,
      },
    },
    async (request, reply) => {
      const result = await pluginsService.getDownloadUrl(
        request.authUser!,
        request.params.id,
        request.query.os
      );
      return reply.status(200).send(result);
    }
  );

  server.post(
    '/api/v1/plugins/:id/activate',
    {
      preHandler: [requireAuth],
      schema: {
        params: pluginIdParamsSchema,
      },
    },
    async (request, reply) => {
      const body = activatePluginBodySchema.parse(request.body ?? {});
      const result = await pluginsService.activatePlugin(
        request.authUser!.sub,
        request.params.id,
        body.installed_version
      );
      return reply.status(200).send(result);
    }
  );

  server.delete(
    '/api/v1/plugins/:id/activate',
    {
      preHandler: [requireAuth],
      schema: {
        params: pluginIdParamsSchema,
      },
    },
    async (request, reply) => {
      const result = await pluginsService.deactivatePlugin(
        request.authUser!.sub,
        request.params.id
      );
      return reply.status(200).send(result);
    }
  );

  // --- Endpoints para admin-app ---
  server.get(
    '/api/v1/admin/plugins',
    {
      preHandler: [requireAdmin],
    },
    async (_request, reply) => {
      const result = await pluginsService.listAllForAdmin();
      return reply.status(200).send(result);
    }
  );

  server.post(
    '/api/v1/admin/plugins',
    {
      preHandler: [requireAdmin],
      schema: {
        body: createPluginBodySchema,
      },
    },
    async (request, reply) => {
      const result = await pluginsService.createPlugin(
        request.authAdmin!.sub,
        request.body
      );
      return reply.status(201).send(result);
    }
  );

  server.patch(
    '/api/v1/admin/plugins/:id',
    {
      preHandler: [requireAdmin],
      schema: {
        params: pluginIdParamsSchema,
        body: updatePluginBodySchema,
      },
    },
    async (request, reply) => {
      const result = await pluginsService.updatePlugin(
        request.authAdmin!.sub,
        request.params.id,
        request.body
      );
      return reply.status(200).send(result);
    }
  );

  server.delete(
    '/api/v1/admin/plugins/:id',
    {
      preHandler: [requireAdmin],
      schema: {
        params: pluginIdParamsSchema,
        querystring: deletePluginQuerySchema,
      },
    },
    async (request, reply) => {
      const result = await pluginsService.deletePlugin(
        request.authAdmin!.sub,
        request.params.id,
        request.query.hard
      );
      return reply.status(200).send(result);
    }
  );
}
