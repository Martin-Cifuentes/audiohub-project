import type { DbQueryable } from '../db/pool.js';

export interface AuditEntry {
  actorId: string | null;
  action: string;
  targetUserId?: string | null;
  metadata?: Record<string, unknown>;
}

export async function recordAuditLog(
  db: DbQueryable,
  entry: AuditEntry
): Promise<void> {
  await db.query(
    `
    INSERT INTO audit_logs (actor_id, action, target_user_id, metadata)
    VALUES ($1, $2, $3, $4::jsonb)
    `,
    [
      entry.actorId,
      entry.action,
      entry.targetUserId ?? null,
      JSON.stringify(entry.metadata ?? {}),
    ]
  );
}
