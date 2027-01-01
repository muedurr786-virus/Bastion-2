import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Eye,
  Info,
  ShieldAlert,
  ShieldOff,
  XCircle,
} from 'lucide-react';
import type { BlockStatus, ServerStatus, ThreatSeverity, ThreatStatus } from '../types/security';
import {
  SERVER_STATUS_LABELS,
  SEVERITY_LABELS,
  THREAT_STATUS_LABELS,
} from '../types/security';

export function SeverityText({ severity }: { severity: ThreatSeverity }) {
  const styles: Record<ThreatSeverity, string> = {
    critical: 'text-red-600 dark:text-red-400',
    high: 'text-amber-600 dark:text-amber-400',
    medium: 'text-blue-600 dark:text-blue-400',
    low: 'text-slate-600 dark:text-slate-400',
  };

  const Icon =
    severity === 'critical'
      ? AlertCircle
      : severity === 'high'
      ? AlertTriangle
      : severity === 'medium'
      ? Info
      : Eye;

  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${styles[severity]}`}>
      <Icon className="w-3.5 h-3.5 shrink-0" />
      {SEVERITY_LABELS[severity]}
    </span>
  );
}

export function ServerStatusText({ status }: { status: ServerStatus }) {
  const styles: Record<ServerStatus, string> = {
    healthy: 'text-emerald-600 dark:text-emerald-400',
    warning: 'text-amber-600 dark:text-amber-400',
    critical: 'text-red-600 dark:text-red-400',
    quarantined: 'text-slate-600 dark:text-slate-300',
  };

  const Icon =
    status === 'healthy'
      ? CheckCircle2
      : status === 'warning'
      ? AlertTriangle
      : status === 'critical'
      ? ShieldAlert
      : ShieldOff;

  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${styles[status]}`}>
      <Icon className="w-3.5 h-3.5 shrink-0" />
      {SERVER_STATUS_LABELS[status]}
    </span>
  );
}

export function ThreatStatusText({ status }: { status: ThreatStatus }) {
  const styles: Record<ThreatStatus, string> = {
    open: 'text-red-600 dark:text-red-400',
    investigating: 'text-amber-600 dark:text-amber-400',
    mitigated: 'text-emerald-600 dark:text-emerald-400',
    dismissed: 'text-slate-500 dark:text-slate-400',
  };

  const Icon =
    status === 'open'
      ? AlertCircle
      : status === 'investigating'
      ? Eye
      : status === 'mitigated'
      ? CheckCircle2
      : XCircle;

  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${styles[status]}`}>
      <Icon className="w-3.5 h-3.5 shrink-0" />
      {THREAT_STATUS_LABELS[status]}
    </span>
  );
}

export function BlockStatusText({ status }: { status: BlockStatus }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${
        status === 'active'
          ? 'text-red-600 dark:text-red-400'
          : 'text-slate-500 dark:text-slate-400'
      }`}
    >
      {status === 'active' ? (
        <ShieldOff className="w-3.5 h-3.5 shrink-0" />
      ) : (
        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
      )}
      {status === 'active' ? 'Blocked' : 'Released'}
    </span>
  );
}
