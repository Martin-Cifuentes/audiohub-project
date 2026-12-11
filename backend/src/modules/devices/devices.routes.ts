import type { FastifyInstance } from 'fastify';
import type { DevicesService } from './devices.service.js';

export function registerDevicesRoutes(
  app: FastifyInstance,
  devicesService: DevicesService,
  requireAuth: (req: any, reply: any) => Promise<void>
): void {
  app.post(
    '/api/v1/devices/unlink',
    {
      preHandler: [requireAuth],
    },
    async (request, reply) => {
      const result = await devicesService.unlinkCurrentDevice(request.authUser!);
      return reply.status(200).send(result);
    }
  );
}
