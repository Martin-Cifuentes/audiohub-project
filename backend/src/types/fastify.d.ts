import type { AdminTokenClaims, UserTokenClaims } from '../security/jwt.js';

declare module 'fastify' {
  interface FastifyRequest {
    authUser?: UserTokenClaims;
    authAdmin?: AdminTokenClaims;
  }
}

export {};
