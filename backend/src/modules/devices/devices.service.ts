import { type DbPool, withTransaction } from '../../db/pool.js';
import { recordAuditLog } from '../../security/audit.js';
import type { UserTokenClaims } from '../../security/jwt.js';

export class DevicesService {
  constructor(private readonly pool: DbPool) {}

  async unlinkCurrentDevice(claims: UserTokenClaims) {
    await withTransaction(this.pool, async (tx) => {
      await tx.query(
        `
        UPDATE user_devices
        SET is_active = FALSE, unlinked_at = NOW()
        WHERE user_id = $1 AND machine_id_hash = $2 AND is_active = TRUE
        `,
        [claims.sub, claims.mid]
      );

      await tx.query(
        `
        UPDATE users
        SET active_session_id = NULL
        WHERE id = $1
        `,
        [claims.sub]
      );

      await recordAuditLog(tx, {
        actorId: claims.sub,
        action: 'DEVICE_UNLINK',
        targetUserId: claims.sub,
        metadata: { machine_id_hash: claims.mid },
      });
    });

    return { unlinked: true };
  }
}
