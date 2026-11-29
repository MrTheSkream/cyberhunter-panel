// Types and pure helpers for "Accès de récupération" - the read-only SSH/rsync
// account an external NAS (Synology Active Backup for Business, ...) uses to
// PULL backups off this server. The shapes mirror the backend contract of
// GET/PUT /api/recovery-access exactly; the password is never part of them.

export interface RecoveryPath {
  /** Exposed to the NAS, read-only, as `/<name>`. */
  name: string;
  /** Absolute path on this server. */
  host_path: string;
}

export interface RecoveryKey {
  fingerprint: string;
  comment: string;
}

export interface RecoveryEvent {
  at: string;
  message: string;
}

export type RecoveryPasswordStatus = "set" | "locked" | "none";

export interface RecoveryAccess {
  enabled: boolean;
  /** True once the panel owns the sshd/sudoers/wrapper files. */
  managed: boolean;
  /** Hand-made files found and not yet adopted. */
  legacy_detected: boolean;
  username: string;
  /** The first one is the directory the session starts in. */
  paths: RecoveryPath[];
  /** Empty = any source address may try to authenticate. */
  allowed_ips: string[];
  password_status: RecoveryPasswordStatus;
  ssh_keys: RecoveryKey[];
  /** null = no staleness alert. */
  alert_after_hours: number | null;
  last_pull: { at: string; command: string } | null;
  /** Newest first. */
  recent_events: RecoveryEvent[];
}

/** Body of PUT /api/recovery-access. */
export interface RecoveryAccessUpdate {
  enabled: boolean;
  username: string;
  paths: RecoveryPath[];
  allowed_ips: string[];
  /** Full public key lines. Replaces the installed set. */
  ssh_public_keys: string[];
  alert_after_hours: number | null;
}

/** "il y a 3 h" - French relative time, coarse on purpose. */
export function timeAgoFr(dateStr: string, now: Date = new Date()): string {
  const t = new Date(dateStr).getTime();
  if (Number.isNaN(t)) return dateStr;
  const seconds = Math.floor((now.getTime() - t) / 1000);
  if (seconds < 60) return "à l'instant";
  if (seconds < 3600) return `il y a ${Math.floor(seconds / 60)} min`;
  if (seconds < 86400) return `il y a ${Math.floor(seconds / 3600)} h`;
  const days = Math.floor(seconds / 86400);
  if (days < 30) return `il y a ${days} j`;
  return `le ${new Date(t).toLocaleDateString("fr-FR")}`;
}

/** Absolute date in French, for titles and event lists. */
export function formatDateFr(dateStr: string): string {
  const d = new Date(dateStr);
  if (Number.isNaN(d.getTime())) return dateStr;
  return d.toLocaleString("fr-FR", {
    year: "numeric", month: "short", day: "numeric",
    hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
}

/**
 * Whether the last pull is older than the alert threshold. Only meaningful when
 * access is enabled and a threshold is set; no pull at all counts as stale.
 */
export function isStale(a: RecoveryAccess, now: Date = new Date()): boolean {
  if (!a.enabled || a.alert_after_hours == null) return false;
  if (!a.last_pull) return true;
  const t = new Date(a.last_pull.at).getTime();
  if (Number.isNaN(t)) return false;
  return now.getTime() - t > a.alert_after_hours * 3600 * 1000;
}

/** One non-empty, trimmed line per entry. */
export function splitLines(text: string): string[] {
  return text.split(/\r?\n/).map(l => l.trim()).filter(l => l.length > 0);
}

/**
 * Parse the alert threshold field: empty = no alert (null), otherwise a
 * positive whole number of hours. Returns undefined when the input is invalid.
 */
export function parseAlertHours(raw: string): number | null | undefined {
  const v = raw.trim();
  if (v === "") return null;
  if (!/^\d+$/.test(v)) return undefined;
  const n = Number(v);
  return n >= 1 ? n : undefined;
}
