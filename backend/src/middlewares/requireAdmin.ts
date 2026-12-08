import type { FastifyReply, FastifyRequest } from 'fastify';
import type { DbPool } from '../db/pool.js';
import { AppError } from '../errors/AppError.js';
import type { AdminTokenClaims, JwtService } from '../security/jwt.js';
import { extractBearerToken } from './requireAuth.js';

export function createRequireAdmin(jwtService: JwtService, pool: DbPool) {
  return async function requireAdmin(
    request: FastifyRequest,
    _reply: FastifyReply
  ): Promise<void> {
    const token = extractBearerToken(request);

    let claims: AdminTokenClaims;
    try {
      claims = await jwtService.verifyToken<AdminTokenClaims>(token);
    } catch {
      throw new AppError(401, 'INVALID_TOKEN', 'Token administrativo inválido o expirado.');
    }

    if (claims.role !== 'admin') {
      throw new AppError(403, 'FORBIDDEN', 'Acceso restringido a administradores.');
    }

    if (claims.mfa !== true) {
      throw new AppError(401, 'MFA_REQUIRED', 'Se requiere verificación 2FA.');
    }

    const result = await pool.query<{
      id: string;
      role: string;
      totp_enabled: boolean;
    }>(
      `
      SELECT id, role, totp_enabled
      FROM users
      WHERE id = $1
      `,
      [claims.sub]
    );

    if (result.rowCount === 0 || result.rows[0].role !== 'admin') {
      throw new AppError(403, 'FORBIDDEN', 'Administrador no autorizado.');
    }

    if (!result.rows[0].totp_enabled) {
      throw new AppError(403, 'MFA_DISABLED', 'El administrador no tiene 2FA habilitado.');
    }

    request.authAdmin = claims;
  };
}
