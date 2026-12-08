import type { SubscriptionStatus } from '../types/admin';

const LABELS: Record<SubscriptionStatus, string> = {
  active: 'Activo',
  expired: 'Expirado',
  suspended: 'Suspendido',
};

export function StatusBadge({ status }: { status: SubscriptionStatus }) {
  return <span className={`badge ${status}`}>{LABELS[status]}</span>;
}
