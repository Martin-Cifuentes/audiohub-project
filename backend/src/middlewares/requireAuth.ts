import type { FastifyReply, FastifyRequest } from 'fastify';
import type { DbPool } from '../db/pool.js';
import { AppError } from '../errors/AppError.js';
import type { JwtService, UserTokenClaims } from '../security/jwt.js';

export function extractBearerToken(request: FastifyRequest): string {
  const header = request.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    throw new AppError(401, 'UNAUTHORIZED', 'Token Bearer requerido.');
  }
  const token = header.slice('Bearer '.length).trim();
  if (!token) {
    throw new AppError(401, 'UNAUTHORIZED', 'Token Bearer vacío.');
  }
  return token;
}

export function createRequireAuth(jwtService: JwtService, pool: DbPool) {
  return async function requireAuth(
    request: FastifyRequest,
    _reply: FastifyReply
  ): Promise<void> {
    const token = extractBearerToken(request);

    let claims: UserTokenClaims;
    try {
      claims = await jwtService.verifyToken<UserTokenClaims>(token);
    } catch {
      throw new AppError(401, 'INVALID_TOKEN', 'Token inválido o expirado.');
    }

    if (!claims.sub || !claims.sid || !claims.mid) {
      throw new AppError(401, 'INVALID_TOKEN', 'Claims de sesión incompletos.');
    }

    const result = await pool.query<{
      id: string;
      active_session_id: string | null;
      subscription_status: string;
      subscription_expires_at: Date | null;
    }>(
      `
      SELECT id, active_session_id, subscription_status, subscription_expires_at
      FROM users
      WHERE id = $1
      `,
      [claims.sub]
    );

    if (result.rowCount === 0) {
      throw new AppError(401, 'SESSION_REVOKED', 'Usuario no encontrado.');
    }

    const user = result.rows[0];
    if (!user.active_session_id || user.active_session_id !== claims.sid) {
      throw new AppError(
        401,
        'SESSION_REVOKED',
        'La sesión ha sido revocada o reemplazada.'
      );
    }

    request.authUser = claims;
  };
}
