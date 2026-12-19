import { Link } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { useState, useEffect } from "react";
import { api } from "../api";
import ProvisionLog from "../components/ProvisionLog";
import { PrereqCallout, type PrereqResult } from "../components/Prerequisite";
import { InfoTip } from "../components/FieldHelp";
import ConfirmDialog from "../components/ConfirmDialog";
import { MailAntivirusToggle } from "../components/ClamavCard";
import { useServerIps, serverIpOptionLabel, type ServerIp } from "../utils/serverIps";

interface MailServiceState {
  installed: boolean;
  running: boolean;
}

/** The full shape `/mail/status` returns.
 *
 * The agent computes `running` as `postfix && dovecot && opendkim && configured` -
 * four terms. A banner that names two of them sends the operator to check services
 * that may both be perfectly healthy, which is what GitHub #110's reporter hit.
 * `configured` is the term with no service to check at all: it means opendkim.conf
 * and its trusted-hosts file are on disk, and it is the one an interrupted install
 * leaves false. */
interface MailStatus extends MailServiceState {
  configured?: boolean;
  postfix?: MailServiceState;
  dovecot?: MailServiceState;
  opendkim?: MailServiceState;
}

interface MailDomain {
  id: string;
  domain: string;
  dkim_selector: string;
  dkim_public_key: string | null;
  catch_all: string | null;
  enabled: boolean;
  created_at: string;
  /** Forced sending IP; null = automatic (follows the website of the same name). */
  send_ip_id?: string | null;
  /** IP mail actually leaves from; null = the primary IP. */
  effective_send_ip?: string | null;
  send_ip_source?: "forced" | "site" | "primary";
  /** Certificate presented by SNI for `mail.<domain>` (Postfix 465/587, Dovecot). */
  host_cert_status?: HostCertStatus;
  /** Expiry of that certificate (ISO), null when there is none. */
  host_cert_expiry?: string | null;
  /** Short reason of the last failure, null otherwise. */
  host_cert_error?: string | null;
}

type HostCertStatus = "none" | "pending_dns" | "active" | "imported" | "failed";

/** What `GET /mail/webmail/status` answers. `mail_host` is the IMAP/SMTP host
 *  Roundcube dials; `mail_host_ok` is false when it is not the panel host
 *  (no certificate on the box covers it, so every login fails). */
interface WebmailStatus {
  installed: boolean;
  running: boolean;
  port: number;
  mail_host?: string | null;
  expected_mail_host?: string | null;
  mail_host_ok?: boolean | null;
}

/** What `POST /mail/domains/{id}/host-cert/retry` answers. */
interface HostCertState {
  host_cert_status: HostCertStatus;
  host_cert_expiry: string | null;
  host_cert_error: string | null;
}

/** Days left before `expiry`, null when unknown. */
function hostCertDaysLeft(expiry: string | null | undefined): number | null {
  if (!expiry) return null;
  const t = new Date(expiry).getTime();
  if (Number.isNaN(t)) return null;
  return (t - Date.now()) / 86_400_000;
}

/** `Retry now` is pointless while a valid certificate has more than 30 days left:
 *  the auto-healer renews it on its own below that. */
function hostCertCanRetry(d: MailDomain): boolean {
  const status = d.host_cert_status ?? "none";
  if (status !== "active" && status !== "imported") return true;
  const left = hostCertDaysLeft(d.host_cert_expiry);
  return left === null || left <= 30;
}

/** Badge for the `mail.<domain>` certificate. Same date format as a site's SSL expiry. */
function HostCertBadge({ domain, compact = false }: { domain: MailDomain; compact?: boolean }) {
  const status = domain.host_cert_status ?? "none";
  const host = `mail.${domain.domain}`;
  const date = domain.host_cert_expiry ? new Date(domain.host_cert_expiry).toLocaleDateString() : null;
  let label: string;
  let tone: string;
  let title: string | undefined;
  switch (status) {
    case "active":
      label = date ? `Active until ${date}` : "Active";
      tone = "bg-rust-500/10 text-rust-400 border-rust-500/20";
      break;
    case "imported":
      label = date ? `Imported, until ${date}` : "Imported";
      tone = "bg-accent-500/10 text-accent-400 border-accent-500/20";
      break;
    case "pending_dns":
      label = "Waiting for DNS";
      tone = "bg-warn-500/10 text-warn-400 border-warn-500/20";
      title = `${host} does not point to this server yet`;
      break;
    case "failed":
      label = `Failed: ${domain.host_cert_error || "unknown error"}`;
      tone = "bg-danger-500/10 text-danger-400 border-danger-500/20";
      title = domain.host_cert_error || undefined;
      break;
    default:
      label = "No certificate";
      tone = "bg-dark-700 text-dark-300 border-dark-500";
  }
  return (
    <span
      className={`inline-flex items-center gap-1 max-w-full px-2 py-0.5 rounded-full border font-medium ${compact ? "text-[10px]" : "text-xs"} ${tone}`}
      title={title ?? `${host}: ${label}`}
    >
      {!compact && <span className="font-mono">{host}</span>}
      <span className="truncate">{label}</span>
    </span>
  );
}

interface MailAccount {
  id: string;
  domain_id: string;
  email: string;
  display_name: string | null;
  quota_mb: number;
  enabled: boolean;
  forward_to: string | null;
  /** With forward_to: also deliver to this mailbox. */
  keep_copy?: boolean;
  autoresponder_enabled: boolean;
  autoresponder_subject: string | null;
  autoresponder_body: string | null;
  created_at: string;
}

interface MailAlias {
  id: string;
  source_email: string;
  destination_email: string;
  created_at: string;
}

interface DnsRecord {
  type: string;
  name: string;
  content: string;
  description: string;
}

interface QueueItem {
  id: string;
  sender: string;
  recipients: string;
  size: string;
  arrival_time: string;
  status: string;
}

/** One file of the agent's own listing (`GET /mail/backups`), shown as
 *  "Legacy backups". Two shapes: the old `{file, email, size}` and the new
 *  `{filename, size_bytes, modified}`, which carries no address. */
interface MailBackup {
  file: string;
  email: string | null;
  size: number;
}

type LegacyMailBackupEntry = {
  file?: string; email?: string; size?: number;
  filename?: string; size_bytes?: number; modified?: string;
};

function normalizeLegacyBackups(data: { backups?: LegacyMailBackupEntry[]; files?: LegacyMailBackupEntry[] }): MailBackup[] {
  const list = data.files ?? data.backups ?? [];
  return list
    .map((e) => ({
      file: e.file ?? e.filename ?? "",
      email: e.email ?? null,
      size: e.size ?? e.size_bytes ?? 0,
    }))
    .filter((b) => b.file !== "");
}

/** A row of `mail_backups`, written by the backup policies. */
interface PolicyMailBackup {
  id: string;
  server_id: string | null;
  kind: "mailbox" | "config";
  mail_domain: string | null;
  mailbox: string | null;
  email: string | null;
  filename: string;
  size_bytes: number;
  encrypted: boolean;
  encryption_key_version: number;
  policy_id: string | null;
  uploaded: boolean;
  sha256_hash: string | null;
  created_at: string;
}

/** A restore either answers at once, or hands back the agent's job to follow. */
interface RestoreAnswer {
  ok?: boolean;
  status?: string;
  job_id?: string;
  server_id?: string;
  message?: string;
  messages?: number;
  account_recreated?: boolean;
  started?: boolean;
}

interface BackupJobStatus {
  status: "running" | "done" | "failed";
  result: Record<string, unknown> | null;
  error: string | null;
}

/** Follow a long restore the backend handed back as a job: every 5 s, for at
 *  most 30 minutes. Resolves with the job's result, rejects with its error. */
async function waitForBackupJob(serverId: string, jobId: string): Promise<Record<string, unknown> | null> {
  const deadline = Date.now() + 30 * 60 * 1000;
  while (Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 5000));
    const s = await api.get<BackupJobStatus>(
      `/backup-orchestrator/backup-jobs/${encodeURIComponent(serverId)}/${encodeURIComponent(jobId)}`,
    );
    if (s.status === "done") return s.result;
    if (s.status === "failed") throw new Error(s.error || "The restore failed on the server");
  }
  throw new Error("The restore is still running on the server after 30 minutes. Check the mailbox before trying again.");
}

interface DnsCheckItem {
  status: string;
  type: string;
  expected?: string;
  actual?: string;
}

// A DNSxL that could not be reached is not a DNSxL that said "no". `listed` is null
// for any zone whose RFC 5782 control probe failed, and `status` is the verdict the
// card must render - "clean" is reserved for a run in which every zone was asked.
interface BlacklistReport {
  ip: string;
  results: { rbl: string; name: string; listed: boolean | null; checked: boolean }[];
  listed_count: number;
  checked_count: number;
  total_count: number;
  status: "clean" | "listed" | "unknown";
  clean: boolean;
}

interface MailLogStats {
  sent: number;
  received: number;
  bounced: number;
  rejected: number;
}

interface MailLogEntry {
  time: string;
  message: string;
  level?: string;
  from?: string;
  to?: string;
  status?: string;
  message_id?: string;
}

interface MailLogs {
  stats: MailLogStats;
  recent: MailLogEntry[];
}

interface StorageAccount {
  email: string;
  bytes: number;
  mb: number;
}

interface TlsStatus {
  inbound_tls: string;
  outbound_tls: string;
  inbound_enforced: boolean;
  outbound_enforced: boolean;
}

type RelayScope = "all" | "microsoft";

// GET /mail/relay/status. Never carries the password.
type RelayStatus =
  | { configured: false; relayhost: string; legacy: boolean }
  | {
      configured: true;
      host: string;
      port: number | null;
      scope: RelayScope;
      username: string | null;
      relayhost: string;
      legacy: boolean;
      transport_declared?: boolean;
    };

const RELAY_SCOPE_LABEL: Record<RelayScope, string> = {
  all: "All outbound mail",
  microsoft: "Microsoft recipients only",
};

type RelayPresetId = "custom" | "smtp2go" | "brevo" | "mailjet" | "sendgrid" | "ses";

interface RelayPreset {
  label: string;
  host: string;
  port: number;
  username?: string;
  hint?: string;
  spf: string | null;
}

const RELAY_PRESETS: Record<RelayPresetId, RelayPreset> = {
  custom: { label: "Custom", host: "", port: 587, spf: null },
  smtp2go: { label: "SMTP2GO", host: "mail.smtp2go.com", port: 2525, hint: "Ports 2525, 587, 8025 or 25 (STARTTLS).", spf: "include:spf.smtp2go.com" },
  brevo: { label: "Brevo", host: "smtp-relay.brevo.com", port: 587, hint: "Port 587 (STARTTLS); 2525 also works.", spf: "include:spf.brevo.com" },
  mailjet: { label: "Mailjet", host: "in-v3.mailjet.com", port: 587, hint: "Port 587 (STARTTLS); 25 and 2525 also work.", spf: "include:spf.mailjet.com" },
  sendgrid: { label: "SendGrid", host: "smtp.sendgrid.net", port: 587, username: "apikey", hint: "Username is the literal word \"apikey\"; the password is your API key. Ports 587, 25 or 2525 (STARTTLS).", spf: "include:sendgrid.net" },
  ses: { label: "Amazon SES", host: "email-smtp.eu-west-1.amazonaws.com", port: 587, hint: "Replace the region in the host with your SES region. Ports 587, 25 or 2587 (STARTTLS). Use SMTP credentials, not IAM access keys.", spf: "include:amazonses.com" },
};

const RELAY_PRESET_ORDER: RelayPresetId[] = ["custom", "smtp2go", "brevo", "mailjet", "sendgrid", "ses"];

// Mirrors the agent's checks so Save is disabled early; the agent stays authoritative.
function relayFormError(host: string, port: string, username: string, password: string): string | null {
  const h = host.trim();
  if (!h) return "Host is required.";
  if (/\s/.test(h) || /[[\]/]/.test(h)) return "Host must not contain spaces, brackets or slashes.";
  if (!/^\d+$/.test(port.trim())) return "Port must be a whole number.";
  const p = Number(port.trim());
  if (p < 1 || p > 65535) return "Port must be between 1 and 65535.";
  if (p === 465) return "Port 465 (implicit TLS) is not supported: use 587 or 2525 (STARTTLS).";
  if (!username) return "Username is required.";
  if (/\s/.test(username) || username.includes(":")) return "Username must not contain spaces or ':'.";
  if (!password) return "Password is required.";
  if (/\s/.test(password)) return "Password must not contain spaces.";
  return null;
}

export default function Mail() {
  const { user } = useAuth();
  /**
   * Every role may open this page now; what it shows is decided per caller.
   *
   * This deliberately has NO early `return <Navigate>`. The one that used to be
   * here sat ABOVE the forty `useState` calls below it, so the number of hooks
   * this component rendered depended on whether `user` had arrived yet - the
   * hazard was pre-existing and is removed by adopting the house pattern rather
   * than by patching it. Sites.tsx has always done it this way: read the role,
   * render conditionally, let the backend scope the data.
   *
   * `isAdmin` gates the HOST-level console - the mail server itself, and every
   * service that belongs to the machine rather than to a domain. A non-admin
   * gets the part the backend will actually answer: their own domains, and the
   * mailboxes, aliases and DNS records under them.
   */
  const isAdmin = user?.role === "admin";
  const [domains, setDomains] = useState<MailDomain[]>([]);
  const [selectedDomain, setSelectedDomain] = useState<MailDomain | null>(null);
  const [tab, setTab] = useState<"accounts" | "aliases" | "dns" | "settings" | "queue" | "logs">("accounts");
  const [accounts, setAccounts] = useState<MailAccount[]>([]);
  const [aliases, setAliases] = useState<MailAlias[]>([]);
  const [dnsRecords, setDnsRecords] = useState<DnsRecord[]>([]);
  const [queue, setQueue] = useState<QueueItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [message, setMessage] = useState({ text: "", type: "" });

  // Forms
  const [showAddDomain, setShowAddDomain] = useState(false);
  const [newDomain, setNewDomain] = useState("");
  const [savingDomain, setSavingDomain] = useState(false);
  // Sending IP ("" = automatic). The IP list is `/server-ips`, an admin route,
  // and so is everything that picks from it.
  const [newSendIpId, setNewSendIpId] = useState("");
  const { ips: serverIps } = useServerIps(isAdmin);
  const [sendIpId, setSendIpId] = useState("");
  const [savingSendIp, setSavingSendIp] = useState(false);
  const [sendIpMessage, setSendIpMessage] = useState<{ text: string; error: boolean } | null>(null);

  const [showAddAccount, setShowAddAccount] = useState(false);
  const [accEmail, setAccEmail] = useState("");
  const [accPassword, setAccPassword] = useState("");
  const [accName, setAccName] = useState("");
  const [accQuota, setAccQuota] = useState("1024");
  const [savingAccount, setSavingAccount] = useState(false);

  const [showAddAlias, setShowAddAlias] = useState(false);
  const [aliasSource, setAliasSource] = useState("");
  const [aliasDest, setAliasDest] = useState("");
  const [savingAlias, setSavingAlias] = useState(false);

  const [editAccount, setEditAccount] = useState<MailAccount | null>(null);
  const [editPassword, setEditPassword] = useState("");
  const [editQuota, setEditQuota] = useState("");
  const [editForward, setEditForward] = useState("");
  const [editKeepCopy, setEditKeepCopy] = useState(false);
  const [editAutoEnabled, setEditAutoEnabled] = useState(false);
  const [editAutoSubject, setEditAutoSubject] = useState("");
  const [editAutoBody, setEditAutoBody] = useState("");

  // Mail server status
  /* `/mail/status` has always returned a per-service breakdown AND a `configured`
     flag; this page used to destructure only `installed`/`running` and throw the rest
     away, which is why the "not running" banner could name nothing more specific than
     the two services an operator was most likely to already be looking at. */
  const [mailStatus, setMailStatus] = useState<MailStatus | null>(null);
  const [installing, setInstalling] = useState(false);
  const [installId, setInstallId] = useState<string | null>(null);
  const [showSetupGuide, setShowSetupGuide] = useState(false);

  // Mail services
  const [rspamd, setRspamd] = useState<{ installed: boolean; running: boolean } | null>(null);
  const [webmail, setWebmail] = useState<WebmailStatus | null>(null);
  const [relay, setRelay] = useState<RelayStatus | null>(null);
  const [relayPreset, setRelayPreset] = useState<RelayPresetId>("custom");
  const [relayScope, setRelayScope] = useState<RelayScope>("all");
  const [savingRelay, setSavingRelay] = useState(false);
  const [relayHost, setRelayHost] = useState("");
  const [relayPort, setRelayPort] = useState("587");
  const [relayUser, setRelayUser] = useState("");
  const [relayPass, setRelayPass] = useState("");
  const [showRelayForm, setShowRelayForm] = useState(false);
  const [blacklist, setBlacklist] = useState<BlacklistReport | null>(null);
  const [checkingBl, setCheckingBl] = useState(false);

  // Rate limiting
  const [rateLimit, setRateLimit] = useState<{ configured: boolean; rate: string } | null>(null);
  const [rateLimitValue, setRateLimitValue] = useState("100/hour");

  // TLS enforcement
  const [tls, setTls] = useState<{ inbound_tls: string; outbound_tls: string; inbound_enforced: boolean; outbound_enforced: boolean } | null>(null);

  // Mailbox backups
  const [backups, setBackups] = useState<MailBackup[]>([]);
  const [backingUp, setBackingUp] = useState<string | null>(null);
  // Policy-driven backups (`mail_backups`), and the per-row "Replace current mail" choice.
  const [policyBackups, setPolicyBackups] = useState<PolicyMailBackup[]>([]);
  const [replaceMail, setReplaceMail] = useState<Record<string, boolean>>({});
  const [restoringId, setRestoringId] = useState<string | null>(null);

  // DNS verification
  const [dnsCheck, setDnsCheck] = useState<{ checks: DnsCheckItem[]; all_pass: boolean; prereq?: PrereqResult } | null>(null);
  const [checkingDns, setCheckingDns] = useState(false);

  // Mail logs
  const [mailLogs, setMailLogs] = useState<MailLogs | null>(null);

  // Storage usage
  const [storage, setStorage] = useState<Record<string, { bytes: number; mb: number }>>({});

  // Bulk import
  const [showBulkImport, setShowBulkImport] = useState(false);
  const [bulkImportText, setBulkImportText] = useState("");
  const [importing, setImporting] = useState(false);
  const [pendingConfirm, setPendingConfirm] = useState<{ type: string; label: string; data?: Record<string, unknown> } | null>(null);

  // No domain in the body: webmail is server-wide, and the agent dials the
  // panel's own host (the selected domain's apex has no mail certificate).
  const installWebmail = async () => {
    try {
      const r = await api.post<{ port: number; mail_host?: string }>("/mail/webmail/install", { port: webmail?.port || 8888 });
      setWebmail({ installed: true, running: true, port: r.port || 8888, mail_host: r.mail_host ?? null, expected_mail_host: r.mail_host ?? null, mail_host_ok: true });
      setMessage({ text: "Roundcube deployed", type: "success" });
    } catch (e) { setMessage({ text: e instanceof Error ? e.message : "Failed", type: "error" }); }
  };

  const loadMailStatus = async () => {
    try {
      const data = await api.get<MailStatus>("/mail/status");
      setMailStatus(data);
    } catch { setMailStatus({ installed: false, running: false }); }
  };

  const handleInstall = async () => {
    setInstalling(true);
    setMessage({ text: "", type: "" });
    try {
      const result = await api.post<{ install_id?: string }>("/mail/install", {});
      if (result.install_id) {
        setInstallId(result.install_id);
      } else {
        setMessage({ text: "Mail server installed and configured", type: "success" });
        setInstalling(false);
        loadMailStatus();
      }
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Installation failed", type: "error" });
      setInstalling(false);
    }
  };

  const loadDomains = async () => {
    try {
      const data = await api.get<MailDomain[]>("/mail/domains");
      setDomains(data);
      if (data.length > 0 && !selectedDomain) selectDomain(data[0]);
    } catch { /* no domains yet */ }
    finally { setLoading(false); }
  };

  const selectDomain = async (domain: MailDomain) => {
    setSelectedDomain(domain);
    loadDomainData(domain.id);
  };

  const loadDomainData = async (domainId: string) => {
    api.get<MailAccount[]>(`/mail/domains/${domainId}/accounts`).then(setAccounts).catch(() => setAccounts([]));
    api.get<MailAlias[]>(`/mail/domains/${domainId}/aliases`).then(setAliases).catch(() => setAliases([]));
    api.get<{ records: DnsRecord[] }>(`/mail/domains/${domainId}/dns`).then(d => setDnsRecords(d.records || [])).catch(() => setDnsRecords([]));
  };

  const loadQueue = async () => {
    try {
      const data = await api.get<{ queue: QueueItem[] }>("/mail/queue");
      setQueue(data.queue || []);
    } catch { setQueue([]); }
  };

  const loadMailLogs = async () => {
    try { const data = await api.get<MailLogs>("/mail/logs"); setMailLogs(data); }
    catch { setMailLogs(null); }
  };

  const loadRelay = () => {
    api.get<RelayStatus>("/mail/relay/status").then(setRelay).catch(() => {});
  };

  // The password is never pre-filled (the API does not return it) and is
  // dropped from state whenever the form closes.
  const closeRelayForm = () => {
    setShowRelayForm(false);
    setRelayPass("");
  };

  const openRelayForm = () => {
    if (relay?.configured) {
      setRelayHost(relay.host);
      setRelayPort(relay.port != null ? String(relay.port) : "587");
      setRelayUser(relay.username ?? "");
      setRelayScope(relay.scope);
      const match = RELAY_PRESET_ORDER.find((id) => id !== "custom" && RELAY_PRESETS[id].host === relay.host);
      setRelayPreset(match ?? (relay.host.endsWith(".amazonaws.com") ? "ses" : "custom"));
    } else {
      setRelayHost(""); setRelayPort("587"); setRelayUser("");
      setRelayScope("all");
      setRelayPreset("custom");
    }
    setRelayPass("");
    setShowRelayForm(true);
  };

  const applyRelayPreset = (id: RelayPresetId) => {
    setRelayPreset(id);
    if (id === "custom") return;
    const p = RELAY_PRESETS[id];
    setRelayHost(p.host);
    setRelayPort(String(p.port));
    if (p.username) setRelayUser(p.username);
  };

  const saveRelay = async () => {
    if (relayFormError(relayHost, relayPort, relayUser, relayPass)) return;
    setSavingRelay(true);
    try {
      await api.post("/mail/relay/configure", {
        host: relayHost.trim(),
        port: Number(relayPort.trim()),
        username: relayUser,
        password: relayPass,
        scope: relayScope,
      });
      closeRelayForm();
      loadRelay();
      setMessage({ text: "SMTP relay configured", type: "success" });
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed", type: "error" });
    } finally {
      setSavingRelay(false);
    }
  };

  const loadStorage = () => {
    api.get<{ accounts: StorageAccount[] }>("/mail/storage").then(d => {
      const map: Record<string, { bytes: number; mb: number }> = {};
      d.accounts.forEach((a) => { map[a.email] = { bytes: a.bytes, mb: a.mb }; });
      setStorage(map);
    }).catch(() => {});
  };

  const loadBackups = async () => {
    try {
      const data = await api.get<{ backups?: LegacyMailBackupEntry[]; files?: LegacyMailBackupEntry[] }>("/mail/backups");
      setBackups(normalizeLegacyBackups(data));
    }
    catch { setBackups([]); }
    try { setPolicyBackups(await api.get<PolicyMailBackup[]>("/backup-orchestrator/mail-backups?limit=200")); }
    catch { setPolicyBackups([]); }
  };

  const restoreMailbox = async (b: PolicyMailBackup, mode: "merge" | "replace") => {
    setRestoringId(b.id);
    try {
      const res = await api.post<RestoreAnswer>(`/mail/backups/${b.id}/restore`, { mode });
      if (res.job_id && res.server_id && res.status === "running") {
        setMessage({ text: res.message || `Restoring ${b.email ?? "the mailbox"}, this can take a while`, type: "success" });
        await waitForBackupJob(res.server_id, res.job_id);
      }
      setMessage({
        text: `Mailbox ${b.email ?? ""} restored (${mode === "replace" ? "replaced" : "merged"})${res.account_recreated ? ", account recreated" : ""}`,
        type: "success",
      });
    } finally {
      setRestoringId(null);
    }
  };

  // GET /api/mail/domains is the only call on this page that is not AdminUser.
  // It answers 200 with [] for a caller who owns no matching site, so it is safe
  // to fire unconditionally and it is what decides whether there is anything
  // here at all.
  useEffect(() => { loadDomains(); }, []);

  // The HOST-level console. Every call below is AdminUser in the backend, so for
  // any other role this block is eight guaranteed 403s - and they would not even
  // read as failures: each `.catch` swallows into an empty state, which is how a
  // client would have been shown "Mail Server Not Installed" for a mail server
  // that is running perfectly well. Not firing them is the fix; hiding the
  // panels they populate is not enough.
  useEffect(() => {
    if (!isAdmin) return;
    loadMailStatus();
    loadStorage();
    api.get<{ installed: boolean; running: boolean }>("/mail/rspamd/status").then(setRspamd).catch(() => {});
    api.get<WebmailStatus>("/mail/webmail/status").then(setWebmail).catch(() => {});
    api.get<RelayStatus>("/mail/relay/status").then(setRelay).catch(() => {});
    api.get<{ configured: boolean; rate: string }>("/mail/rate-limit/status").then(setRateLimit).catch(() => {});
    api.get<TlsStatus>("/mail/tls/status").then(setTls).catch(() => {});
    loadBackups();
  }, [isAdmin]);

  // Both tabs are admin-only and are not offered below, so these are already
  // unreachable for anyone else. The role test is here anyway: a tab strip is a
  // render decision, and a render decision must never be the only thing standing
  // between a caller and a request they cannot make.
  useEffect(() => { if (isAdmin && tab === "queue") loadQueue(); }, [tab, isAdmin]);
  useEffect(() => { if (isAdmin && tab === "logs") loadMailLogs(); }, [tab, isAdmin]);

  const handleAddDomain = async () => {
    setSavingDomain(true);
    setMessage({ text: "", type: "" });
    try {
      const body: Record<string, unknown> = { domain: newDomain };
      if (newSendIpId) body.send_ip_id = newSendIpId;
      const domain = await api.post<MailDomain>("/mail/domains", body);
      setNewDomain("");
      setNewSendIpId("");
      setShowAddDomain(false);
      await loadDomains();
      selectDomain(domain);
      setMessage({ text: "Domain added with DKIM keys generated", type: "success" });
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed", type: "error" });
    } finally { setSavingDomain(false); }
  };

  useEffect(() => { setSendIpId(selectedDomain?.send_ip_id ?? ""); }, [selectedDomain?.id, selectedDomain?.send_ip_id]);
  useEffect(() => { setSendIpMessage(null); }, [selectedDomain?.id]);

  const primaryIp: ServerIp | undefined = serverIps.find((ip) => ip.is_primary);
  /** The declared IP that mail of the selected domain leaves from, if known. */
  const effectiveSendIp: ServerIp | undefined = selectedDomain
    ? (selectedDomain.effective_send_ip
        ? serverIps.find((ip) => ip.ip === selectedDomain.effective_send_ip)
        : primaryIp)
    : undefined;
  const effectiveSendIpText =
    selectedDomain?.effective_send_ip || (primaryIp ? `${primaryIp.ip} (primary IP)` : "the primary IP");

  const handleSaveSendIp = async () => {
    if (!selectedDomain) return;
    setSavingSendIp(true);
    setSendIpMessage(null);
    try {
      const updated = await api.put<MailDomain>(`/mail/domains/${selectedDomain.id}/send-ip`, { send_ip_id: sendIpId || null });
      setDomains((prev) => prev.map((d) => (d.id === updated.id ? updated : d)));
      setSelectedDomain(updated);
      // SPF (ip4:) follows the sending IP: refresh the records shown.
      loadDomainData(updated.id);
      setSendIpMessage({ text: "Sending IP saved", error: false });
    } catch (e) {
      setSendIpMessage({ text: e instanceof Error ? e.message : "Save failed", error: true });
    } finally { setSavingSendIp(false); }
  };

  const [retryingHostCert, setRetryingHostCert] = useState<string | null>(null);
  const handleRetryHostCert = async (domain: MailDomain) => {
    setRetryingHostCert(domain.id);
    try {
      const res = await api.post<HostCertState>(`/mail/domains/${domain.id}/host-cert/retry`, {});
      const patch = (d: MailDomain): MailDomain => (d.id === domain.id ? { ...d, ...res } : d);
      setDomains((prev) => prev.map(patch));
      setSelectedDomain((prev) => (prev ? patch(prev) : prev));
      const host = `mail.${domain.domain}`;
      if (res.host_cert_status === "active" || res.host_cert_status === "imported") {
        setMessage({ text: `Certificate for ${host} is in place`, type: "success" });
      } else if (res.host_cert_status === "pending_dns") {
        setMessage({ text: `${host} does not point to this server yet`, type: "error" });
      } else {
        setMessage({ text: `Certificate for ${host} failed: ${res.host_cert_error || "unknown error"}`, type: "error" });
      }
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Retry failed", type: "error" });
    } finally { setRetryingHostCert(null); }
  };

  const handleDeleteDomain = (domain: MailDomain) => {
    setPendingConfirm({
      type: "delete_domain",
      label: `Delete mail domain "${domain.domain}"? All accounts and aliases will be removed.`,
      data: { id: domain.id }
    });
  };

  const handleAddAccount = async () => {
    if (!selectedDomain) return;
    setSavingAccount(true);
    try {
      await api.post(`/mail/domains/${selectedDomain.id}/accounts`, {
        email: accEmail.includes("@") ? accEmail : `${accEmail}@${selectedDomain.domain}`,
        password: accPassword,
        display_name: accName || null,
        quota_mb: parseInt(accQuota) || 1024,
      });
      setAccEmail(""); setAccPassword(""); setAccName(""); setAccQuota("1024");
      setShowAddAccount(false);
      loadDomainData(selectedDomain.id);
      setMessage({ text: "Mailbox created", type: "success" });
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed", type: "error" });
    } finally { setSavingAccount(false); }
  };

  const handleDeleteAccount = (account: MailAccount) => {
    if (!selectedDomain) return;
    setPendingConfirm({
      type: "delete_account",
      label: `Delete mailbox "${account.email}"?`,
      data: { domainId: selectedDomain.id, accountId: account.id }
    });
  };

  const handleUpdateAccount = async () => {
    if (!selectedDomain || !editAccount) return;
    try {
      const body: Record<string, unknown> = {};
      if (editPassword) body.password = editPassword;
      if (editQuota) body.quota_mb = parseInt(editQuota);
      // "" clears the forward on the backend (null would leave it in place
      // while keep_copy goes false, silently dropping local delivery).
      body.forward_to = editForward.trim();
      body.keep_copy = editForward ? editKeepCopy : false;
      body.autoresponder_enabled = editAutoEnabled;
      if (editAutoSubject) body.autoresponder_subject = editAutoSubject;
      if (editAutoBody) body.autoresponder_body = editAutoBody;
      await api.put(`/mail/domains/${selectedDomain.id}/accounts/${editAccount.id}`, body);
      setEditAccount(null);
      loadDomainData(selectedDomain.id);
      setMessage({ text: "Account updated", type: "success" });
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed", type: "error" });
    }
  };

  const handleAddAlias = async () => {
    if (!selectedDomain) return;
    setSavingAlias(true);
    try {
      await api.post(`/mail/domains/${selectedDomain.id}/aliases`, {
        source_email: aliasSource.includes("@") ? aliasSource : `${aliasSource}@${selectedDomain.domain}`,
        destination_email: aliasDest,
      });
      setAliasSource(""); setAliasDest("");
      setShowAddAlias(false);
      loadDomainData(selectedDomain.id);
      setMessage({ text: "Alias created", type: "success" });
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed", type: "error" });
    } finally { setSavingAlias(false); }
  };

  const handleDeleteAlias = (alias: MailAlias) => {
    if (!selectedDomain) return;
    setPendingConfirm({
      type: "delete_alias",
      label: `Delete alias "${alias.source_email}"?`,
      data: { domainId: selectedDomain.id, aliasId: alias.id }
    });
  };

  const openEditAccount = (acc: MailAccount) => {
    setEditAccount(acc);
    setEditPassword("");
    setEditQuota(String(acc.quota_mb));
    setEditForward(acc.forward_to || "");
    setEditKeepCopy(acc.keep_copy ?? false);
    setEditAutoEnabled(acc.autoresponder_enabled);
    setEditAutoSubject(acc.autoresponder_subject || "");
    setEditAutoBody(acc.autoresponder_body || "");
  };

  const executeConfirm = async () => {
    if (!pendingConfirm) return;
    const { type, data } = pendingConfirm;
    setPendingConfirm(null);
    try {
      switch (type) {
        case "delete_domain": {
          const id = data?.id as string;
          await api.delete(`/mail/domains/${id}`);
          if (selectedDomain?.id === id) { setSelectedDomain(null); setAccounts([]); setAliases([]); }
          loadDomains();
          setMessage({ text: "Domain removed", type: "success" });
          break;
        }
        case "delete_account": {
          const domainId = data?.domainId as string;
          const accountId = data?.accountId as string;
          await api.delete(`/mail/domains/${domainId}/accounts/${accountId}`);
          loadDomainData(domainId);
          setMessage({ text: "Mailbox deleted", type: "success" });
          break;
        }
        case "delete_alias": {
          const domainId = data?.domainId as string;
          const aliasId = data?.aliasId as string;
          await api.delete(`/mail/domains/${domainId}/aliases/${aliasId}`);
          loadDomainData(domainId);
          setMessage({ text: "Alias deleted", type: "success" });
          break;
        }
        case "remove_relay": {
          await api.post("/mail/relay/remove", {});
          closeRelayForm();
          loadRelay();
          setMessage({ text: "Relay removed", type: "success" });
          break;
        }
        case "remove_webmail": {
          await api.post("/mail/webmail/remove", {});
          setWebmail({ installed: false, running: false, port: 0 });
          setMessage({ text: "Roundcube removed", type: "success" });
          break;
        }
        case "restore_mailbox": {
          const b = policyBackups.find((x) => x.id === (data?.id as string));
          if (b) await restoreMailbox(b, data?.mode === "replace" ? "replace" : "merge");
          break;
        }
        case "restore_all_mail": {
          const res = await api.post<RestoreAnswer>(`/mail/backups/${data?.id as string}/restore-all`, {});
          setMessage({ text: res.message || "Restoring all mail in the background. The result is recorded in the system log.", type: "success" });
          break;
        }
        case "restore_backup": {
          await api.post("/mail/restore", { email: data?.email as string, file: data?.file as string });
          setMessage({ text: "Mailbox restored", type: "success" });
          break;
        }
        case "delete_backup": {
          await api.post("/mail/backups/delete", { file: data?.file as string });
          loadBackups();
          setMessage({ text: "Backup deleted", type: "success" });
          break;
        }
      }
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Action failed", type: "error" });
    }
  };

  if (loading) {
    return (
      <div className="p-6 lg:p-8 animate-fade-up">
        <h1 className="text-sm font-medium text-dark-300 uppercase font-mono tracking-widest mb-6">Mail</h1>
        <div className="bg-dark-800 border border-dark-500 p-6 animate-pulse">
          <div className="h-6 bg-dark-700 rounded w-48 mb-4" />
          <div className="h-4 bg-dark-700 rounded w-32" />
        </div>
      </div>
    );
  }

  return (
    <div className="animate-fade-up">
      <div className="page-header">
        <div>
          <h1 className="page-header-title">Mail</h1>
          <p className="page-header-subtitle">Manage email domains, mailboxes, and aliases</p>
        </div>
        <div className="flex items-center gap-2">
          {/* Creating a mail domain is `create_domain`, which stays AdminUser.
              Offering the button to someone the backend will refuse is the same
              broken promise Sites.tsx names in its own empty state. */}
          {!isAdmin ? null : showAddDomain ? (
            <button onClick={() => setShowAddDomain(false)} className="px-4 py-2 text-dark-300 border border-dark-600 rounded-lg text-sm font-medium hover:text-dark-100 hover:border-dark-400 transition-colors">
              Cancel
            </button>
          ) : (
            <button
              onClick={() => setShowAddDomain(true)}
              disabled={!mailStatus?.installed}
              title={!mailStatus?.installed ? "Install Mail Server in Settings → Services first" : ""}
              className={`px-4 py-2 rounded-lg text-sm font-medium transition-colors ${mailStatus?.installed ? "bg-rust-500 text-white hover:bg-rust-600" : "bg-dark-700 text-dark-400 cursor-not-allowed"}`}
            >
              Add Domain
            </button>
          )}
        </div>
      </div>

      <div className="p-6 lg:p-8">

      {message.text && (
        <div className={`mb-4 px-4 py-3 rounded-lg text-sm border ${message.type === "success" ? "bg-rust-500/10 text-rust-400 border-rust-500/20" : "bg-danger-500/10 text-danger-400 border-danger-500/20"}`}>
          {message.text}
        </div>
      )}

      {/* Issue #120: this prompt is armed from triggers scattered across the domain
          sidebar, the service cards and the tab panels below, so it portals to
          document.body instead of rendering as a bar here that the operator never
          scrolls to see. */}
      {pendingConfirm && (
        <ConfirmDialog
          label={pendingConfirm.label}
          tone={["delete_domain", "delete_account", "delete_backup"].includes(pendingConfirm.type) ? "danger" : "warn"}
          onConfirm={executeConfirm}
          onCancel={() => setPendingConfirm(null)}
        />
      )}

      {/* Mail Server Not Installed - redirect to Services.
          ADMIN ONLY, and not merely because installing is an admin action. This
          block links to /settings, which is `adminOnly` in the nav registry, so
          for anybody else it is a call to action pointing at a door that is not
          on their map. It reached them by accident, too: `mail_status` is
          AdminUser, its 403 is caught into {installed:false}, and this is what
          that renders. A client's mail server is not uninstalled - it is simply
          none of their business, and the honest answer is to say nothing. */}
      {isAdmin && mailStatus && !mailStatus.installed && (
        <div className="mb-6 bg-dark-800 border border-dark-500 p-5">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-medium text-dark-50">Mail Server Not Installed</h3>
              <p className="text-xs text-dark-300 mt-0.5">Postfix + Dovecot + OpenDKIM need to be installed to manage email.</p>
            </div>
            <Link
              to="/settings?tab=services"
              className="px-4 py-2 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600 shrink-0 ml-4"
            >
              Go to Settings &rarr; Services
            </Link>
          </div>
        </div>
      )}

      {isAdmin && mailStatus && mailStatus.installed && !mailStatus.running && (
        <div className="mb-4 px-4 py-3 rounded-lg text-sm border bg-warn-500/10 text-warn-400 border-warn-500/20">
          {(() => {
            /* Name the term that is actually false. The old copy said "Check Postfix
               and Dovecot services" for every cause, including the two it does not
               mention - so an operator whose services were both `active` was told to
               look at them, found nothing wrong, and had learned nothing (#110). */
            const stopped = (["postfix", "dovecot", "opendkim"] as const).filter(
              (s) => mailStatus[s] && !mailStatus[s]!.running
            );
            const unconfigured = mailStatus.configured === false;
            const label = { postfix: "Postfix", dovecot: "Dovecot", opendkim: "OpenDKIM" };
            if (stopped.length === 0 && unconfigured) {
              return (
                <>
                  Mail server packages are installed but the setup did not finish - OpenDKIM
                  is not configured yet. The services themselves are fine; re-run{" "}
                  <span className="font-medium">Settings &rarr; Services &rarr; Install Mail Server</span>{" "}
                  to complete it.
                </>
              );
            }
            if (stopped.length > 0) {
              const names = stopped.map((s) => label[s]).join(", ");
              return (
                <>
                  Mail server is installed but not running -{" "}
                  <span className="font-medium">{names}</span>{" "}
                  {stopped.length === 1 ? "is" : "are"} stopped
                  {unconfigured ? ", and OpenDKIM is not configured yet" : ""}.
                </>
              );
            }
            /* No per-service detail in the response (an older agent). Say that, rather
               than inventing a cause. */
            return "Mail server is installed but not running. Check the Postfix, Dovecot and OpenDKIM services.";
          })()}
        </div>
      )}

      {/* Mail Services - rspamd, webmail, relay, blacklist, rate limit, TLS.
          All six belong to the machine, not to a domain, and all six are
          AdminUser. The `isAdmin` term is not redundant beside
          `mailStatus?.installed`: mailStatus is null for a non-admin because the
          request is never made, and a render gate that depends on a fetch not
          having happened is a gate that a future refactor silently removes. */}
      {isAdmin && mailStatus?.installed && (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 mb-6">
          {/* Spam Filter (Rspamd) */}
          {rspamd && (
            <div className="bg-dark-800 rounded-lg border border-dark-500 p-4 elevation-1">
              <div className="flex items-center justify-between mb-2">
                <h3 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">Spam Filter</h3>
                <div className={`w-2.5 h-2.5 rounded-full ${rspamd.running ? "bg-rust-500" : rspamd.installed ? "bg-warn-500" : "bg-dark-500"}`} />
              </div>
              <p className="text-sm text-dark-100 mb-3">
                {rspamd.running ? "Active" : rspamd.installed ? "Stopped" : "Not installed"}
              </p>
              {!rspamd.installed ? (
                <button onClick={async () => {
                  try { await api.post("/mail/rspamd/install", {}); setRspamd({ installed: true, running: true }); setMessage({ text: "Rspamd installed", type: "success" }); }
                  catch (e) { setMessage({ text: e instanceof Error ? e.message : "Failed", type: "error" }); }
                }} className="w-full px-3 py-1.5 bg-rust-500 text-white rounded text-xs font-medium hover:bg-rust-600 transition-colors">Install Rspamd</button>
              ) : (
                <button onClick={async () => {
                  try { await api.post("/mail/rspamd/toggle", { enable: !rspamd.running }); setRspamd({ ...rspamd, running: !rspamd.running }); }
                  catch (e) { setMessage({ text: e instanceof Error ? e.message : "Failed", type: "error" }); }
                }} className={`w-full px-3 py-1.5 rounded text-xs font-medium transition-colors ${rspamd.running ? "bg-dark-700 text-dark-100 hover:bg-dark-600" : "bg-rust-500 text-white hover:bg-rust-600"}`}>
                  {rspamd.running ? "Disable" : "Enable"}
                </button>
              )}
              {/* ClamAV through Rspamd's antivirus module (06-clamav). */}
              <MailAntivirusToggle rspamdKey={`${rspamd.installed}:${rspamd.running}`} />
            </div>
          )}

          {/* Webmail (Roundcube) */}
          {webmail && (
            <div className="bg-dark-800 rounded-lg border border-dark-500 p-4 elevation-1">
              <div className="flex items-center justify-between mb-2">
                <h3 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">Webmail</h3>
                <div className={`w-2.5 h-2.5 rounded-full ${webmail.running ? "bg-rust-500" : webmail.installed ? "bg-warn-500" : "bg-dark-500"}`} />
              </div>
              <p className="text-sm text-dark-100 mb-3">
                {webmail.running ? `Running (:${webmail.port})` : webmail.installed ? "Stopped" : "Not installed"}
              </p>
              {webmail.installed && webmail.mail_host_ok === false && (
                <p className="text-xs text-warn-500 mb-3" title={webmail.expected_mail_host ? `Expected ${webmail.expected_mail_host}` : "The panel has no certificate yet"}>
                  {`Connects to ${webmail.mail_host ?? "an unknown host"}, which no certificate covers: logins fail. Reinstall to use the panel host.`}
                </p>
              )}
              {!webmail.installed ? (
                <button onClick={installWebmail} className="w-full px-3 py-1.5 bg-rust-500 text-white rounded text-xs font-medium hover:bg-rust-600 transition-colors">Install Roundcube</button>
              ) : (
                <div className="flex gap-2">
                  {webmail.mail_host_ok === false && (
                    <button onClick={installWebmail} className="flex-1 px-3 py-1.5 bg-rust-500 text-white rounded text-xs font-medium hover:bg-rust-600 transition-colors">Reinstall</button>
                  )}
                  {webmail.running && (
                    <a href="/webmail/" target="_blank" rel="noopener noreferrer" className="flex-1 px-3 py-1.5 bg-dark-700 text-dark-100 rounded text-xs font-medium hover:bg-dark-600 transition-colors text-center">Open</a>
                  )}
                  <button onClick={() => setPendingConfirm({ type: "remove_webmail", label: "Remove Roundcube webmail?" })}
                    className="flex-1 px-3 py-1.5 bg-dark-700 text-dark-100 rounded text-xs font-medium hover:bg-dark-600 transition-colors">Remove</button>
                </div>
              )}
            </div>
          )}

          {/* SMTP Relay */}
          <div className="bg-dark-800 rounded-lg border border-dark-500 p-4 elevation-1">
            <div className="flex items-center justify-between mb-2">
              <h3 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">SMTP Relay</h3>
              <div className={`w-2.5 h-2.5 rounded-full ${relay?.configured ? "bg-rust-500" : "bg-dark-500"}`} />
            </div>
            <p className={`text-sm text-dark-100 truncate ${relay?.configured ? "mb-1" : "mb-3"}`} title={relay?.relayhost || ""}>
              {relay?.configured ? relay.relayhost : "Direct delivery"}
            </p>
            {relay?.configured && (
              <div className="mb-3 space-y-0.5">
                <p className="text-xs text-dark-300">{RELAY_SCOPE_LABEL[relay.scope] ?? relay.scope}</p>
                {relay.username && <p className="text-xs text-dark-400 truncate" title={relay.username}>User: <span className="font-mono">{relay.username}</span></p>}
              </div>
            )}
            {relay?.legacy && (
              <p className="text-xs text-warn-400 mb-3">Configured by an older version — save it again to migrate (credentials must be re-entered).</p>
            )}
            {relay?.configured ? (
              <div className="flex gap-2">
                <button onClick={openRelayForm} className="flex-1 px-3 py-1.5 bg-rust-500 text-white rounded text-xs font-medium hover:bg-rust-600 transition-colors">Edit</button>
                <button onClick={() => setPendingConfirm({ type: "remove_relay", label: `Remove the SMTP relay (${relay.relayhost})? Outbound mail will be delivered directly.` })}
                  className="flex-1 px-3 py-1.5 bg-dark-700 text-dark-200 hover:bg-dark-600 border border-dark-600 rounded text-xs font-medium transition-colors">Remove Relay</button>
              </div>
            ) : (
              <button onClick={() => (showRelayForm ? closeRelayForm() : openRelayForm())} className="w-full px-3 py-1.5 bg-rust-500 text-white rounded text-xs font-medium hover:bg-rust-600 transition-colors">Configure</button>
            )}
          </div>

          {/* Email Reputation */}
          <div className="bg-dark-800 rounded-lg border border-dark-500 p-4 elevation-1">
            <div className="flex items-center justify-between mb-2">
              <h3 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">Reputation</h3>
              {blacklist && <div className={`w-2.5 h-2.5 rounded-full ${blacklist.status === "clean" ? "bg-rust-500" : blacklist.status === "listed" ? "bg-danger-400" : "bg-dark-400"}`} />}
            </div>
            {blacklist ? (
              <p className={`text-sm mb-3 ${blacklist.status === "clean" ? "text-dark-100" : blacklist.status === "listed" ? "text-danger-400" : "text-dark-300"}`}>
                {blacklist.status === "clean"
                  ? "Clean"
                  : blacklist.status === "listed"
                    ? `${blacklist.listed_count} listed`
                    : `Could not check ${blacklist.total_count - blacklist.checked_count} of ${blacklist.total_count}`}
              </p>
            ) : (
              <p className="text-sm text-dark-100 mb-3">Not checked</p>
            )}
            <button disabled={checkingBl} onClick={async () => {
              setCheckingBl(true);
              try { const data = await api.get<BlacklistReport>("/mail/blacklist-check"); setBlacklist(data); }
              catch (e) { setMessage({ text: e instanceof Error ? e.message : "Check failed", type: "error" }); }
              finally { setCheckingBl(false); }
            }} className="w-full px-3 py-1.5 bg-dark-700 text-dark-200 hover:bg-dark-600 border border-dark-600 rounded text-xs font-medium disabled:opacity-50 transition-colors">
              {checkingBl ? "Checking..." : "Check"}
            </button>
          </div>

          {/* Rate Limiting */}
          <div className="bg-dark-800 rounded-lg border border-dark-500 p-4 elevation-1">
            <h3 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">Rate Limiting</h3>
            <div className="flex items-center gap-2 mt-2">
              <div className={`w-2.5 h-2.5 rounded-full ${rateLimit?.configured ? "bg-rust-500" : "bg-dark-500"}`} />
              <span className="text-sm text-dark-100">{rateLimit?.configured ? rateLimit.rate : "No limit"}</span>
            </div>
            <div className="flex items-center gap-2 mt-3">
              <select value={rateLimitValue} onChange={e => setRateLimitValue(e.target.value)} className="px-2 py-1.5 border border-dark-500 rounded text-xs bg-transparent text-dark-100 focus:ring-2 focus:ring-accent-500 outline-none">
                <option value="50/hour">50/hour</option>
                <option value="100/hour">100/hour</option>
                <option value="500/hour">500/hour</option>
                <option value="1000/day">1000/day</option>
                <option value="5000/day">5000/day</option>
              </select>
              <button onClick={async () => {
                try { await api.post("/mail/rate-limit/set", { rate: rateLimitValue }); setRateLimit({ configured: true, rate: rateLimitValue }); setMessage({ text: "Rate limit set", type: "success" }); }
                catch (e) { setMessage({ text: e instanceof Error ? e.message : "Failed", type: "error" }); }
              }} className="px-2 py-1.5 bg-dark-700 text-dark-200 hover:bg-dark-600 border border-dark-600 rounded text-xs font-medium transition-colors">Set</button>
              {rateLimit?.configured && (
                <button onClick={async () => {
                  try { await api.post("/mail/rate-limit/remove"); setRateLimit({ configured: false, rate: "" }); setMessage({ text: "Rate limit removed", type: "success" }); }
                  catch (e) { setMessage({ text: e instanceof Error ? e.message : "Failed", type: "error" }); }
                }} className="px-2 py-1.5 bg-dark-700 text-dark-200 hover:bg-dark-600 border border-dark-600 rounded text-xs font-medium transition-colors">Remove</button>
              )}
            </div>
          </div>

          {/* TLS Encryption */}
          <div className="bg-dark-800 rounded-lg border border-dark-500 p-4 elevation-1">
            <h3 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">TLS Encryption</h3>
            {tls && (
              <>
                <div className="mt-2 space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-dark-200">Inbound (SMTP)</span>
                    <span className={tls.inbound_enforced ? "text-rust-400 font-medium" : "text-dark-300"}>{tls.inbound_tls || "not set"}</span>
                  </div>
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-dark-200">Outbound (relay)</span>
                    <span className={tls.outbound_enforced ? "text-rust-400 font-medium" : "text-dark-300"}>{tls.outbound_tls || "not set"}</span>
                  </div>
                </div>
                <div className="flex gap-2 mt-3">
                  <button onClick={async () => {
                    try { await api.post("/mail/tls/enforce", { inbound: "encrypt", outbound: "encrypt" }); setTls({ ...tls, inbound_tls: "encrypt", outbound_tls: "encrypt", inbound_enforced: true, outbound_enforced: true }); setMessage({ text: "TLS enforced", type: "success" }); }
                    catch (e) { setMessage({ text: e instanceof Error ? e.message : "Failed", type: "error" }); }
                  }} className="px-2 py-1.5 bg-dark-700 text-dark-200 hover:bg-dark-600 border border-dark-600 rounded text-xs font-medium transition-colors">
                    {tls.inbound_enforced && tls.outbound_enforced ? "Enforced" : "Enforce TLS"}
                  </button>
                  {(tls.inbound_enforced || tls.outbound_enforced) && (
                    <button onClick={async () => {
                      try { await api.post("/mail/tls/enforce", { inbound: "may", outbound: "may" }); setTls({ ...tls, inbound_tls: "may", outbound_tls: "may", inbound_enforced: false, outbound_enforced: false }); setMessage({ text: "TLS set to opportunistic", type: "success" }); }
                      catch (e) { setMessage({ text: e instanceof Error ? e.message : "Failed", type: "error" }); }
                    }} className="px-2 py-1.5 bg-dark-700 text-dark-200 hover:bg-dark-600 border border-dark-600 rounded text-xs font-medium transition-colors">Opportunistic</button>
                  )}
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {/* Blacklist Detail */}
      {blacklist && !blacklist.clean && (
        <div className="mb-4 bg-dark-800 rounded-lg border border-dark-500 p-4">
          <div className="flex items-center justify-between mb-2">
            <h3 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">Blacklist Results</h3>
            <span className="text-xs text-dark-300 font-mono">{blacklist.ip}</span>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-1">
            {blacklist.results.map((r) => (
              <div key={r.rbl} className="flex items-center gap-2 text-xs py-1">
                <div className={`w-2 h-2 rounded-full shrink-0 ${!r.checked ? "bg-dark-400" : r.listed ? "bg-danger-400" : "bg-rust-500"}`} />
                <span className={!r.checked ? "text-dark-400" : r.listed ? "text-danger-400" : "text-dark-300"}>
                  {r.name}{!r.checked && " - no answer"}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* SMTP Relay Configuration Form */}
      {showRelayForm && (
        <div className="mb-6 bg-dark-800 border border-dark-500 p-5 space-y-4">
          <h3 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">{relay?.configured ? "Edit SMTP Relay" : "Configure SMTP Relay"}</h3>
          <p className="text-xs text-dark-200">Route outbound mail through an external SMTP relay (SMTP2GO, Brevo, Mailjet, SendGrid, Amazon SES, etc.).</p>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-dark-200 mb-1">Provider</label>
              <select value={relayPreset} onChange={(e) => applyRelayPreset(e.target.value as RelayPresetId)} className="w-full px-3 py-1.5 border border-dark-500 rounded-lg text-sm bg-transparent text-dark-100 focus:ring-2 focus:ring-accent-500 outline-none">
                {RELAY_PRESET_ORDER.map((id) => (
                  <option key={id} value={id}>{RELAY_PRESETS[id].label}</option>
                ))}
              </select>
              {RELAY_PRESETS[relayPreset].hint && (
                <p className="text-xs text-dark-400 mt-1">{RELAY_PRESETS[relayPreset].hint}</p>
              )}
            </div>
            <div>
              <label className="block text-xs text-dark-200 mb-1">Scope</label>
              <div className="space-y-2">
                {(["all", "microsoft"] as RelayScope[]).map((s) => (
                  <label key={s} className="flex items-start gap-2 cursor-pointer">
                    <input type="radio" name="relay-scope" value={s} checked={relayScope === s} onChange={() => setRelayScope(s)} className="mt-0.5" />
                    <span>
                      <span className="block text-sm text-dark-100">{RELAY_SCOPE_LABEL[s]}</span>
                      <span className="block text-xs text-dark-400">
                        {s === "all"
                          ? "Every message to an external recipient goes through the relay."
                          : "Only mail to Outlook.com consumer domains (hotmail.*, outlook.*, live.*, msn.com…) goes through the relay; everything else is delivered directly. Microsoft 365 business domains are not covered."}
                      </span>
                    </span>
                  </label>
                ))}
              </div>
            </div>
            <div>
              <label className="block text-xs text-dark-200 mb-1">SMTP Host</label>
              <input type="text" value={relayHost} onChange={(e) => setRelayHost(e.target.value)} placeholder="mail.smtp2go.com" className="w-full px-3 py-1.5 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 outline-none" />
            </div>
            <div>
              <label className="block text-xs text-dark-200 mb-1">Port</label>
              <input type="number" min={1} max={65535} step={1} value={relayPort} onChange={(e) => setRelayPort(e.target.value)} placeholder="587" className="w-full px-3 py-1.5 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 outline-none" />
            </div>
            <div>
              <label className="block text-xs text-dark-200 mb-1">Username</label>
              <input type="text" autoComplete="off" value={relayUser} onChange={(e) => setRelayUser(e.target.value)} placeholder="SMTP username" className="w-full px-3 py-1.5 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 outline-none" />
            </div>
            <div>
              <label className="block text-xs text-dark-200 mb-1">Password</label>
              <input type="password" autoComplete="new-password" required value={relayPass} onChange={(e) => setRelayPass(e.target.value)} placeholder={relay?.configured ? "Re-enter the password or API key" : "API key or password"} className="w-full px-3 py-1.5 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 outline-none" />
            </div>
          </div>
          <div className="px-4 py-3 rounded-lg text-xs border bg-warn-500/10 text-warn-400 border-warn-500/20">
            Your provider must have each sender domain verified on its side. Each domain's SPF record must include the provider
            ({RELAY_PRESETS[relayPreset].spf
              ? <>{RELAY_PRESETS[relayPreset].label}: <span className="font-mono">{RELAY_PRESETS[relayPreset].spf}</span></>
              : "the include your provider documents"})
            {" "}and you must publish the provider's DKIM and return-path CNAME records. The panel's DNS tab does not add these for you.
          </div>
          {(() => {
            const formError = relayFormError(relayHost, relayPort, relayUser, relayPass);
            return (
              <div className="flex items-center justify-end gap-2">
                {formError && <p className="text-xs text-dark-400 mr-auto">{formError}</p>}
                <button onClick={closeRelayForm} className="px-4 py-1.5 text-dark-300 border border-dark-600 rounded-lg text-sm font-medium hover:text-dark-100 hover:border-dark-400">Cancel</button>
                <button onClick={saveRelay} disabled={!!formError || savingRelay} className="px-4 py-1.5 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600 disabled:opacity-50">
                  {savingRelay ? "Saving..." : "Save Relay"}
                </button>
              </div>
            );
          })()}
        </div>
      )}

      {/* Add Domain Form */}
      {showAddDomain && (
        <div className="bg-dark-800 border border-dark-500 p-5 mb-6 space-y-4">
          <h3 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">Add Mail Domain</h3>
          <div>
            <label className="block text-xs font-medium text-dark-100 mb-1">Domain</label>
            <input type="text" value={newDomain} onChange={(e) => setNewDomain(e.target.value)} placeholder="example.com" className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 outline-none" />
            <p className="text-[11px] text-dark-300 mt-1">Your domain name, e.g., example.com</p>
          </div>
          {serverIps.some((ip) => !ip.is_primary) && (
            <div>
              <label className="block text-xs font-medium text-dark-100 mb-1">Sending IP</label>
              <select value={newSendIpId} onChange={(e) => setNewSendIpId(e.target.value)} className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm bg-dark-800 font-mono focus:ring-2 focus:ring-accent-500 outline-none">
                <option value="">Automatic (follows the website's IP)</option>
                {serverIps.map((ip) => (
                  <option key={ip.id} value={ip.id}>{serverIpOptionLabel(ip)}</option>
                ))}
              </select>
              <p className="text-[11px] text-dark-300 mt-1">Automatic uses the IP of the website with the same name, or the primary IP if there is none.</p>
            </div>
          )}
          <p className="text-xs text-dark-300">DKIM keys and DNS records (MX, SPF, DKIM, DMARC) will be created automatically.</p>
          <div className="flex justify-end">
            <button onClick={handleAddDomain} disabled={savingDomain || !newDomain} className="px-4 py-2 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600 disabled:opacity-50 flex items-center gap-2">
              {savingDomain && (
                <svg className="w-4 h-4 animate-spin" fill="none" viewBox="0 0 24 24">
                  <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                  <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
                </svg>
              )}
              {savingDomain ? "Creating..." : "Add Domain"}
            </button>
          </div>
        </div>
      )}

      <div className="flex flex-col md:flex-row gap-6">
        {/* Domain Sidebar */}
        {domains.length > 0 && (
          <div className="md:w-60 shrink-0">
            <div className="bg-dark-800 border border-dark-500 overflow-hidden">
              <div className="px-4 py-3 border-b border-dark-600">
                <h3 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">Domains</h3>
              </div>
              <div className="divide-y divide-dark-600">
                {domains.map((d) => (
                  <div key={d.id} className={`px-4 py-3 cursor-pointer hover:bg-dark-800 flex items-center justify-between transition-colors ${selectedDomain?.id === d.id ? "bg-dark-50/5 border-l-2 border-dark-50" : ""}`} onClick={() => selectDomain(d)}>
                    <div className="min-w-0">
                      <span className="text-sm font-medium text-dark-50 truncate font-mono block">{d.domain}</span>
                      <span className="text-[10px] text-dark-300">{d.dkim_public_key ? "DKIM ready" : "No DKIM"}</span>
                      <span className="block mt-1"><HostCertBadge domain={d} compact /></span>
                    </div>
                    {/* `delete_domain` is AdminUser. A site owner manages the
                        mailboxes under a domain; the domain itself is the
                        administrator's to grant and to take away. */}
                    {isAdmin && (
                    <button onClick={(e) => { e.stopPropagation(); handleDeleteDomain(d); }} className="text-dark-300 hover:text-danger-400 shrink-0 ml-2">
                      <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}><path strokeLinecap="round" strokeLinejoin="round" d="m14.74 9-.346 9m-4.788 0L9.26 9m9.968-3.21c.342.052.682.107 1.022.166m-1.022-.165L18.16 19.673a2.25 2.25 0 0 1-2.244 2.077H8.084a2.25 2.25 0 0 1-2.244-2.077L4.772 5.79m14.456 0a48.108 48.108 0 0 0-3.478-.397m-12 .562c.34-.059.68-.114 1.022-.165m0 0a48.11 48.11 0 0 1 3.478-.397m7.5 0v-.916c0-1.18-.91-2.164-2.09-2.201a51.964 51.964 0 0 0-3.32 0c-1.18.037-2.09 1.022-2.09 2.201v.916m7.5 0a48.667 48.667 0 0 0-7.5 0" /></svg>
                    </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* Content */}
        <div className="flex-1 min-w-0">
          {!selectedDomain ? (
            !showAddDomain && (
              <div className="bg-dark-800 border border-dark-500 p-12 text-center">
                <svg className="w-12 h-12 text-dark-300 mx-auto mb-3" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1}><path strokeLinecap="round" strokeLinejoin="round" d="M21.75 6.75v10.5a2.25 2.25 0 0 1-2.25 2.25h-15a2.25 2.25 0 0 1-2.25-2.25V6.75m19.5 0A2.25 2.25 0 0 0 19.5 4.5h-15a2.25 2.25 0 0 0-2.25 2.25m19.5 0v.243a2.25 2.25 0 0 1-1.07 1.916l-7.5 4.615a2.25 2.25 0 0 1-2.36 0L3.32 8.91a2.25 2.25 0 0 1-1.07-1.916V6.75" /></svg>
                {/* The empty state has to say something different to the roles
                    that cannot act on it - the rule Sites.tsx states in its own
                    empty state, and this is the same screen for the same people.
                    "Add a mail domain to get started" is advice a non-admin
                    cannot take: `create_domain` is AdminUser, and mail reaches
                    them only when an administrator creates a domain matching a
                    site they already own. Telling them to do it themselves is
                    the broken promise; telling them who can is the answer. */}
                {domains.length > 0 ? (
                  <p className="text-dark-300">Select a domain</p>
                ) : isAdmin ? (
                  <p className="text-dark-300">Add a mail domain to get started</p>
                ) : (
                  <>
                    <p className="text-dark-200 font-medium">No mail domains yet</p>
                    <p className="text-dark-300 text-sm mt-2 max-w-md mx-auto">
                      Mail follows your sites. When your administrator adds a mail domain
                      matching one of your site names, it appears here and you can manage its
                      mailboxes and aliases yourself.
                    </p>
                  </>
                )}
              </div>
            )
          ) : (
            <div className="bg-dark-800 border border-dark-500">
              {/* Domain header + tabs */}
              <div className="px-5 py-4 border-b border-dark-600">
                <h2 className="text-lg font-semibold text-dark-50 font-mono">{selectedDomain.domain}</h2>
                <p className="text-xs text-dark-200">{accounts.length} mailbox{accounts.length !== 1 ? "es" : ""} · {aliases.length} alias{aliases.length !== 1 ? "es" : ""}</p>
                <div className="mt-2 flex flex-wrap items-center gap-2">
                  <HostCertBadge domain={selectedDomain} />
                  {/* The retry route is AdminUser, like every other write on the domain. */}
                  {isAdmin && hostCertCanRetry(selectedDomain) && (
                    <button
                      onClick={() => handleRetryHostCert(selectedDomain)}
                      disabled={retryingHostCert === selectedDomain.id}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium border border-dark-500 text-dark-100 hover:text-dark-50 hover:border-dark-300 disabled:opacity-50 transition-colors"
                    >
                      {retryingHostCert === selectedDomain.id && <span className="w-3 h-3 border-2 border-white/30 border-t-white rounded-full animate-spin" />}
                      Retry now
                    </button>
                  )}
                </div>
              </div>
              <div className="flex border-b border-dark-600 px-5">
                {/* Queue and Logs are the machine's mail queue and the whole
                    host's mail log - `get_queue` and `mail_logs`, both
                    AdminUser. They are not a filtered view of this domain, so
                    there is nothing to scope them down to. */}
                {(isAdmin
                  ? (["accounts", "aliases", "dns", "settings", "queue", "logs"] as const)
                  : (["accounts", "aliases", "dns"] as const)
                ).map((t) => (
                  <button key={t} onClick={() => setTab(t)} className={`px-4 py-2.5 text-xs font-medium uppercase tracking-wider transition-colors ${tab === t ? "text-dark-50 border-b-2 border-dark-50" : "text-dark-300 hover:text-dark-100"}`}>
                    {t === "dns" ? "DNS Records" : t === "settings" ? "Settings" : t === "queue" ? "Queue" : t === "logs" ? "Logs" : t.charAt(0).toUpperCase() + t.slice(1)}
                  </button>
                ))}
              </div>

              <div className="p-5">
                {/* Accounts Tab */}
                {tab === "accounts" && (
                  <div>
                    <div className="flex items-center justify-between mb-4">
                      <h3 className="text-xs text-dark-300 uppercase tracking-widest">Mailboxes</h3>
                      <div className="flex gap-2">
                        <button onClick={() => setShowBulkImport(!showBulkImport)} className="px-3 py-1.5 bg-dark-700 text-dark-100 rounded text-xs font-medium hover:bg-dark-600">
                          {showBulkImport ? "Cancel Import" : "Bulk Import"}
                        </button>
                        {showAddAccount ? (
                          <button onClick={() => setShowAddAccount(false)} className="px-3 py-1.5 text-dark-300 border border-dark-600 rounded-lg text-xs font-medium hover:text-dark-100 hover:border-dark-400">
                            Cancel
                          </button>
                        ) : (
                          <button onClick={() => setShowAddAccount(true)} className="px-3 py-1.5 bg-rust-500 text-white rounded-lg text-xs font-medium hover:bg-rust-600">
                            Add Mailbox
                          </button>
                        )}
                      </div>
                    </div>

                    {showAddAccount && (
                      <div className="bg-dark-900 border border-dark-500 p-4 mb-4 space-y-3">
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                          <div>
                            <label className="block text-xs text-dark-200 mb-1">Email</label>
                            <div className="flex">
                              <input type="text" value={accEmail} onChange={(e) => setAccEmail(e.target.value)} placeholder="user" className="flex-1 px-3 py-1.5 border border-dark-500 rounded-l-lg text-sm focus:ring-2 focus:ring-accent-500 outline-none" />
                              <span className="px-3 py-1.5 bg-dark-700 border border-l-0 border-dark-500 rounded-r-lg text-sm text-dark-300">@{selectedDomain.domain}</span>
                            </div>
                            <p className="text-[10px] text-dark-300 mt-0.5">Full email address, e.g., user@example.com</p>
                          </div>
                          <div>
                            <label className="block text-xs text-dark-200 mb-1">Password</label>
                            <input type="password" value={accPassword} onChange={(e) => setAccPassword(e.target.value)} placeholder="Min 8 characters" className="w-full px-3 py-1.5 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 outline-none" />
                          </div>
                          <div>
                            <label className="block text-xs text-dark-200 mb-1">Display Name</label>
                            <input type="text" value={accName} onChange={(e) => setAccName(e.target.value)} placeholder="John Doe" className="w-full px-3 py-1.5 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 outline-none" />
                          </div>
                          <div>
                            <label className="block text-xs text-dark-200 mb-1">Quota (MB)</label>
                            <div className="flex items-center">
                              <input type="number" value={accQuota} onChange={(e) => setAccQuota(e.target.value)} className="w-full px-3 py-1.5 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 outline-none" />
                              <span className="text-xs text-dark-300 ml-2 shrink-0">
                                {parseInt(accQuota) >= 1024 ? `${(parseInt(accQuota) / 1024).toFixed(1)} GB` : `${accQuota} MB`}
                              </span>
                            </div>
                            <p className="text-[10px] text-dark-300 mt-0.5">Storage limit in MB, 0 for unlimited</p>
                          </div>
                        </div>
                        <div className="flex justify-end">
                          <button onClick={handleAddAccount} disabled={savingAccount || !accEmail || !accPassword} className="px-4 py-1.5 bg-rust-500 text-white rounded-lg text-xs font-medium hover:bg-rust-600 disabled:opacity-50 flex items-center gap-2">
                            {savingAccount && (
                              <svg className="w-3.5 h-3.5 animate-spin" fill="none" viewBox="0 0 24 24">
                                <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                                <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
                              </svg>
                            )}
                            {savingAccount ? "Creating..." : "Create Mailbox"}
                          </button>
                        </div>
                      </div>
                    )}

                    {showBulkImport && (
                      <div className="bg-dark-900 border border-dark-500 p-4 mb-4">
                        <h4 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest mb-2">Bulk Import Accounts</h4>
                        <p className="text-xs text-dark-200 mb-2">One account per line: <code className="bg-dark-700 px-1 rounded">email:password</code> or <code className="bg-dark-700 px-1 rounded">email:password:quota_mb</code></p>
                        <textarea
                          value={bulkImportText}
                          onChange={(e) => setBulkImportText(e.target.value)}
                          placeholder={"user1@domain.com:StrongPass123\nuser2@domain.com:AnotherPass:2048\ninfo@domain.com:Secret456:512"}
                          rows={6}
                          className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm font-mono focus:ring-2 focus:ring-accent-500 outline-none mb-3"
                        />
                        <button
                          disabled={importing || !bulkImportText.trim()}
                          onClick={async () => {
                            if (!selectedDomain) return;
                            setImporting(true);
                            const lines = bulkImportText.split("\n").filter(l => l.trim() && !l.startsWith("#"));
                            let created = 0;
                            const errors: string[] = [];
                            for (const line of lines) {
                              const parts = line.trim().split(":");
                              if (parts.length < 2) { errors.push(`Invalid: ${line}`); continue; }
                              const [email, password, quotaStr] = parts;
                              const quota = quotaStr ? parseInt(quotaStr) : 1024;
                              try {
                                await api.post(`/mail/domains/${selectedDomain.id}/accounts`, { email: email.trim(), password, quota_mb: quota });
                                created++;
                              } catch (e) {
                                errors.push(`${email}: ${e instanceof Error ? e.message : "failed"}`);
                              }
                            }
                            setMessage({
                              text: `Imported ${created} account(s)${errors.length > 0 ? `. Errors: ${errors.join("; ")}` : ""}`,
                              type: errors.length > 0 ? "error" : "success",
                            });
                            setBulkImportText("");
                            setShowBulkImport(false);
                            setImporting(false);
                            loadDomainData(selectedDomain.id);
                            loadStorage();
                          }}
                          className="px-4 py-2 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600 disabled:opacity-50"
                        >
                          {importing ? "Importing..." : `Import ${bulkImportText.split("\n").filter(l => l.trim() && !l.startsWith("#")).length} Accounts`}
                        </button>
                      </div>
                    )}

                    {accounts.length === 0 ? (
                      <p className="text-dark-300 text-sm text-center py-8">No mailboxes yet</p>
                    ) : (
                      <div className="divide-y divide-dark-600">
                        {accounts.map((acc) => (
                          <div key={acc.id} className="py-3 flex items-center justify-between">
                            <div className="min-w-0">
                              <div className="flex items-center gap-2">
                                <span className="text-sm text-dark-50 font-mono truncate">{acc.email}</span>
                                {!acc.enabled && <span className="px-1.5 py-0.5 text-[9px] bg-dark-600 text-dark-300 uppercase">Disabled</span>}
                                {acc.forward_to && <span className="px-1.5 py-0.5 text-[9px] bg-accent-500/15 text-accent-400 uppercase">{acc.keep_copy ? "Fwd + copy" : "Fwd"}</span>}
                                {acc.autoresponder_enabled && <span className="px-1.5 py-0.5 text-[9px] bg-accent-600/15 text-accent-400 uppercase">Auto</span>}
                              </div>
                              <div className="flex items-center gap-2 flex-wrap">
                                <span className="text-xs text-dark-300">{acc.display_name || ""} · {acc.quota_mb} MB quota</span>
                                {storage[acc.email] && (
                                  <div className="flex items-center gap-2">
                                    <div className="w-20 h-1.5 bg-dark-600 rounded-full overflow-hidden">
                                      <div className="h-full bg-rust-500 rounded-full" style={{ width: `${Math.min(100, (storage[acc.email].mb / acc.quota_mb) * 100)}%` }} />
                                    </div>
                                    <span className="text-xs text-dark-300 font-mono">{storage[acc.email].mb} / {acc.quota_mb} MB</span>
                                  </div>
                                )}
                              </div>
                            </div>
                            <div className="flex items-center gap-1 shrink-0 ml-2">
                              {/* `mailbox_backup` is AdminUser and writes to the
                                  host's backup directory, so it sits in the
                                  admin half even though the mailbox beside it
                                  does not. Edit and Delete on the same row are
                                  `update_account` / `delete_account`, both
                                  AuthUser - they stay. */}
                              {isAdmin && (
                              <button disabled={backingUp === acc.email} onClick={async () => {
                                setBackingUp(acc.email);
                                try { await api.post("/mail/backup", { email: acc.email }); setMessage({ text: `Backup created for ${acc.email}`, type: "success" }); loadBackups(); }
                                catch (e) { setMessage({ text: e instanceof Error ? e.message : "Failed", type: "error" }); }
                                finally { setBackingUp(null); }
                              }} className="p-1.5 text-dark-300 hover:text-rust-400 disabled:opacity-50" title="Backup">
                                {backingUp === acc.email ? (
                                  <svg className="w-4 h-4 animate-spin" fill="none" viewBox="0 0 24 24"><circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" /><path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" /></svg>
                                ) : (
                                  <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}><path strokeLinecap="round" strokeLinejoin="round" d="M20.25 7.5l-.625 10.632a2.25 2.25 0 01-2.247 2.118H6.622a2.25 2.25 0 01-2.247-2.118L3.75 7.5m8.25 3v6.75m0 0l-3-3m3 3l3-3M3.375 7.5h17.25c.621 0 1.125-.504 1.125-1.125v-1.5c0-.621-.504-1.125-1.125-1.125H3.375c-.621 0-1.125.504-1.125 1.125v1.5c0 .621.504 1.125 1.125 1.125z" /></svg>
                                )}
                              </button>
                              )}
                              <button onClick={() => openEditAccount(acc)} className="p-1.5 text-dark-300 hover:text-accent-400" title="Edit">
                                <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}><path strokeLinecap="round" strokeLinejoin="round" d="m16.862 4.487 1.687-1.688a1.875 1.875 0 1 1 2.652 2.652L10.582 16.07a4.5 4.5 0 0 1-1.897 1.13L6 18l.8-2.685a4.5 4.5 0 0 1 1.13-1.897l8.932-8.931Zm0 0L19.5 7.125" /></svg>
                              </button>
                              <button onClick={() => handleDeleteAccount(acc)} className="p-1.5 text-dark-300 hover:text-danger-400" title="Delete">
                                <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}><path strokeLinecap="round" strokeLinejoin="round" d="m14.74 9-.346 9m-4.788 0L9.26 9m9.968-3.21c.342.052.682.107 1.022.166m-1.022-.165L18.16 19.673a2.25 2.25 0 0 1-2.244 2.077H8.084a2.25 2.25 0 0 1-2.244-2.077L4.772 5.79m14.456 0a48.108 48.108 0 0 0-3.478-.397m-12 .562c.34-.059.68-.114 1.022-.165m0 0a48.11 48.11 0 0 1 3.478-.397m7.5 0v-.916c0-1.18-.91-2.164-2.09-2.201a51.964 51.964 0 0 0-3.32 0c-1.18.037-2.09 1.022-2.09 2.201v.916m7.5 0a48.667 48.667 0 0 0-7.5 0" /></svg>
                              </button>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}

                    {/* Edit Account Modal */}
                    {editAccount && (
                      <div className="fixed inset-0 bg-black/30 flex items-center justify-center z-50 p-4 dp-modal-overlay" onClick={() => setEditAccount(null)}>
                        <div className="bg-dark-800 border border-dark-500 p-6 w-full max-w-lg dp-modal" onClick={(e) => e.stopPropagation()}>
                          <h3 className="text-sm font-medium text-dark-50 mb-4">Edit {editAccount.email}</h3>
                          <div className="space-y-3">
                            <div>
                              <label className="block text-xs text-dark-200 mb-1">New Password (leave blank to keep)</label>
                              <input type="password" value={editPassword} onChange={(e) => setEditPassword(e.target.value)} className="w-full px-3 py-1.5 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 outline-none" />
                            </div>
                            <div>
                              <label className="block text-xs text-dark-200 mb-1">Quota (MB)</label>
                              <div className="flex items-center">
                                <input type="number" value={editQuota} onChange={(e) => setEditQuota(e.target.value)} className="w-full px-3 py-1.5 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 outline-none" />
                                <span className="text-xs text-dark-300 ml-2 shrink-0">
                                  {parseInt(editQuota) >= 1024 ? `${(parseInt(editQuota) / 1024).toFixed(1)} GB` : `${editQuota} MB`}
                                </span>
                              </div>
                            </div>
                            <div>
                              <label className="block text-xs text-dark-200 mb-1">Forward To (optional)</label>
                              <input type="email" value={editForward} onChange={(e) => setEditForward(e.target.value)} placeholder="other@example.com" className="w-full px-3 py-1.5 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 outline-none" />
                              <label className={`flex items-center gap-2 mt-2 ${editForward ? "cursor-pointer" : "opacity-50 cursor-not-allowed"}`}>
                                <input type="checkbox" checked={editKeepCopy} disabled={!editForward} onChange={(e) => setEditKeepCopy(e.target.checked)} className="rounded border-dark-500" />
                                <span className="text-sm text-dark-100">Keep a copy in this mailbox</span>
                              </label>
                              <p className="text-[10px] text-dark-300 mt-0.5">Off: mail is only forwarded. On: mail is delivered here and forwarded.</p>
                            </div>
                            <div className="border-t border-dark-600 pt-3">
                              <label className="flex items-center gap-2 cursor-pointer mb-2">
                                <input type="checkbox" checked={editAutoEnabled} onChange={(e) => setEditAutoEnabled(e.target.checked)} className="rounded border-dark-500" />
                                <span className="text-sm text-dark-100">Autoresponder</span>
                              </label>
                              {editAutoEnabled && (
                                <div className="space-y-2 ml-6">
                                  <input type="text" value={editAutoSubject} onChange={(e) => setEditAutoSubject(e.target.value)} placeholder="Subject" className="w-full px-3 py-1.5 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 outline-none" />
                                  <textarea value={editAutoBody} onChange={(e) => setEditAutoBody(e.target.value)} placeholder="Auto-reply message..." rows={3} className="w-full px-3 py-1.5 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 outline-none" />
                                </div>
                              )}
                            </div>
                          </div>
                          <div className="flex justify-end gap-2 mt-4">
                            <button onClick={() => setEditAccount(null)} className="px-4 py-1.5 text-dark-300 border border-dark-600 rounded-lg text-sm font-medium hover:text-dark-100 hover:border-dark-400">Cancel</button>
                            <button onClick={handleUpdateAccount} className="px-4 py-1.5 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600">Save</button>
                          </div>
                        </div>
                      </div>
                    )}

                    {/* Mailbox Backups - `mailbox_backups`, `mailbox_restore`
                        and `mailbox_backup_delete` are all AdminUser, and the
                        list is host-wide rather than scoped to this domain.
                        `backups` is already empty for a non-admin because the
                        fetch is not made, but an emptiness that depends on a
                        request not happening is not a permission check. */}
                    {/* Mailbox backups taken by the backup policies (`mail_backups`).
                        Restore is AdminUser in the backend; the mailbox rows are
                        filtered to the selected domain, the config rows (one per
                        run, host-wide) sit apart and drive "Restore all mail". */}
                    {isAdmin && (() => {
                      const domainName = selectedDomain?.domain;
                      const boxes = policyBackups.filter((b) => b.kind === "mailbox" && b.mail_domain === domainName);
                      const configs = policyBackups.filter((b) => b.kind === "config");
                      if (boxes.length === 0 && configs.length === 0) return null;
                      const badges = (b: PolicyMailBackup) => (
                        <>
                          {b.encrypted && <span className="ml-2 text-[9px] px-1 bg-dark-700 text-accent-400 uppercase tracking-wider rounded" title="Encrypted at rest">Encrypted</span>}
                          {b.uploaded && <span className="ml-1 text-[9px] px-1 bg-dark-700 text-rust-400 uppercase tracking-wider rounded" title="Copied to the remote destination">Remote</span>}
                        </>
                      );
                      return (
                        <div className="mt-4 bg-dark-900 border border-dark-500 rounded-lg overflow-hidden">
                          <div className="px-4 py-2 border-b border-dark-600">
                            <h4 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">Mailbox backups</h4>
                          </div>
                          <div className="divide-y divide-dark-600">
                            {boxes.map((b) => (
                              <div key={b.id} className="px-4 py-2 flex items-center justify-between text-xs gap-3">
                                <div className="min-w-0">
                                  <span className="text-dark-100 font-mono">{b.email ?? b.filename}</span>
                                  <span className="text-dark-300 ml-2">{(b.size_bytes / 1024 / 1024).toFixed(1)} MB</span>
                                  <span className="text-dark-300 ml-2">{new Date(b.created_at).toLocaleString()}</span>
                                  {badges(b)}
                                </div>
                                <div className="flex items-center gap-3 shrink-0">
                                  <label className="flex items-center gap-1 text-dark-300">
                                    <input
                                      type="checkbox"
                                      checked={!!replaceMail[b.id]}
                                      onChange={(e) => setReplaceMail({ ...replaceMail, [b.id]: e.target.checked })}
                                    /> Replace current mail
                                  </label>
                                  <button
                                    disabled={restoringId === b.id}
                                    onClick={() => setPendingConfirm({
                                      type: "restore_mailbox",
                                      label: replaceMail[b.id]
                                        ? "Replace mode overwrites current mail."
                                        : "Restore this mailbox? Messages newer than the backup are kept.",
                                      data: { id: b.id, mode: replaceMail[b.id] ? "replace" : "merge" },
                                    })}
                                    className="text-rust-400 hover:text-rust-300 disabled:opacity-50"
                                  >{restoringId === b.id ? "Restoring..." : "Restore mailbox"}</button>
                                </div>
                              </div>
                            ))}
                            {configs.map((b) => (
                              <div key={b.id} className="px-4 py-2 flex items-center justify-between text-xs gap-3">
                                <div className="min-w-0">
                                  <span className="text-dark-100 font-mono">Mail config</span>
                                  <span className="text-dark-300 ml-2">{new Date(b.created_at).toLocaleString()}</span>
                                  {badges(b)}
                                </div>
                                <button
                                  onClick={() => setPendingConfirm({
                                    type: "restore_all_mail",
                                    label: "Restore all mail from this backup? Missing domains, mailboxes and aliases are recreated, then every mailbox is restored. Messages newer than the backup are kept.",
                                    data: { id: b.id },
                                  })}
                                  className="text-rust-400 hover:text-rust-300 shrink-0"
                                >Restore all mail</button>
                              </div>
                            ))}
                          </div>
                        </div>
                      );
                    })()}

                    {isAdmin && backups.length > 0 && (
                      <div className="mt-4 bg-dark-900 border border-dark-500 rounded-lg overflow-hidden">
                        <div className="px-4 py-2 border-b border-dark-600">
                          <h4 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">Legacy backups</h4>
                        </div>
                        <div className="divide-y divide-dark-600">
                          {backups.map((b) => (
                            <div key={b.file} className="px-4 py-2 flex items-center justify-between text-xs">
                              <div>
                                <span className="text-dark-100 font-mono">{b.email ?? b.file}</span>
                                <span className="text-dark-300 ml-2">{(b.size / 1024 / 1024).toFixed(1)} MB</span>
                              </div>
                              <div className="flex gap-2">
                                {b.email && <button onClick={() => setPendingConfirm({
                                  type: "restore_backup",
                                  label: `Restore ${b.email} from this backup? Current mail data will be overwritten.`,
                                  data: { email: b.email, file: b.file }
                                })} className="text-rust-400 hover:text-rust-300">Restore</button>}
                                <button onClick={() => setPendingConfirm({
                                  type: "delete_backup",
                                  label: "Delete this backup?",
                                  data: { file: b.file }
                                })} className="text-danger-400 hover:text-danger-300">Delete</button>
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {/* Aliases Tab */}
                {tab === "aliases" && (
                  <div>
                    <div className="flex items-center justify-between mb-4">
                      <h3 className="text-xs text-dark-300 uppercase tracking-widest">Aliases & Forwarding</h3>
                      {showAddAlias ? (
                        <button onClick={() => setShowAddAlias(false)} className="px-3 py-1.5 text-dark-300 border border-dark-600 rounded-lg text-xs font-medium hover:text-dark-100 hover:border-dark-400">
                          Cancel
                        </button>
                      ) : (
                        <button onClick={() => setShowAddAlias(true)} className="px-3 py-1.5 bg-rust-500 text-white rounded-lg text-xs font-medium hover:bg-rust-600">
                          Add Alias
                        </button>
                      )}
                    </div>

                    {showAddAlias && (
                      <div className="bg-dark-900 border border-dark-500 p-4 mb-4 space-y-3">
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                          <div>
                            <label className="block text-xs text-dark-200 mb-1">From</label>
                            <input type="text" value={aliasSource} onChange={(e) => setAliasSource(e.target.value)} placeholder={`alias@${selectedDomain.domain}`} className="w-full px-3 py-1.5 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 outline-none" />
                            <p className="text-[10px] text-dark-300 mt-0.5">Source address that will be redirected</p>
                          </div>
                          <div>
                            <label className="block text-xs text-dark-200 mb-1">Deliver To</label>
                            <input type="email" value={aliasDest} onChange={(e) => setAliasDest(e.target.value)} placeholder="user@example.com" className="w-full px-3 py-1.5 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 outline-none" />
                            <p className="text-[10px] text-dark-300 mt-0.5">Destination mailbox for forwarded mail</p>
                          </div>
                        </div>
                        <div className="flex justify-end">
                          <button onClick={handleAddAlias} disabled={savingAlias || !aliasSource || !aliasDest} className="px-4 py-1.5 bg-rust-500 text-white rounded-lg text-xs font-medium hover:bg-rust-600 disabled:opacity-50 flex items-center gap-2">
                            {savingAlias && (
                              <svg className="w-3.5 h-3.5 animate-spin" fill="none" viewBox="0 0 24 24">
                                <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                                <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
                              </svg>
                            )}
                            {savingAlias ? "Creating..." : "Create Alias"}
                          </button>
                        </div>
                      </div>
                    )}

                    {aliases.length === 0 ? (
                      <p className="text-dark-300 text-sm text-center py-8">No aliases yet</p>
                    ) : (
                      <div className="divide-y divide-dark-600">
                        {aliases.map((a) => (
                          <div key={a.id} className="py-3 flex items-center justify-between">
                            <div className="flex items-center gap-2 text-sm font-mono min-w-0">
                              <span className="text-dark-50 truncate">{a.source_email}</span>
                              <svg className="w-4 h-4 text-dark-300 shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}><path strokeLinecap="round" strokeLinejoin="round" d="M13.5 4.5 21 12m0 0-7.5 7.5M21 12H3" /></svg>
                              <span className="text-dark-200 truncate">{a.destination_email}</span>
                            </div>
                            <button onClick={() => handleDeleteAlias(a)} className="p-1.5 text-dark-300 hover:text-danger-400 shrink-0 ml-2">
                              <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}><path strokeLinecap="round" strokeLinejoin="round" d="m14.74 9-.346 9m-4.788 0L9.26 9m9.968-3.21c.342.052.682.107 1.022.166m-1.022-.165L18.16 19.673a2.25 2.25 0 0 1-2.244 2.077H8.084a2.25 2.25 0 0 1-2.244-2.077L4.772 5.79m14.456 0a48.108 48.108 0 0 0-3.478-.397m-12 .562c.34-.059.68-.114 1.022-.165m0 0a48.11 48.11 0 0 1 3.478-.397m7.5 0v-.916c0-1.18-.91-2.164-2.09-2.201a51.964 51.964 0 0 0-3.32 0c-1.18.037-2.09 1.022-2.09 2.201v.916m7.5 0a48.667 48.667 0 0 0-7.5 0" /></svg>
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {/* DNS Records Tab */}
                {tab === "dns" && (
                  <div>
                    <div className="flex items-center justify-between mb-4">
                      <h3 className="text-xs text-dark-300 uppercase tracking-widest">
                        Required DNS Records
                        <InfoTip id="mail.domain.records" />
                      </h3>
                      {/* The RECORDS come from `domain_dns`, which is AuthUser -
                          a site owner needs to see what to publish, and that is
                          the whole point of the tab. VERIFYING them is
                          `dns_check`, which is AdminUser, so the button goes and
                          the records stay. */}
                      {isAdmin && (
                      <button disabled={checkingDns} onClick={async () => {
                        if (!selectedDomain) return;
                        setCheckingDns(true);
                        try {
                          const data = await api.get<{ checks: DnsCheckItem[]; all_pass: boolean; prereq?: PrereqResult }>(`/mail/domains/${selectedDomain.id}/dns-check`);
                          setDnsCheck(data);
                        } catch (e) { setMessage({ text: e instanceof Error ? e.message : "Check failed", type: "error" }); }
                        finally { setCheckingDns(false); }
                      }} className="px-3 py-1.5 bg-rust-500 text-white rounded text-xs font-medium hover:bg-rust-600 disabled:opacity-50">
                        {checkingDns ? "Checking..." : "Verify DNS"}
                      </button>
                      )}
                    </div>

                    {dnsCheck && (
                      <div className="mb-4 bg-dark-900 border border-dark-500 p-4 space-y-2">
                        <p className={`text-sm font-medium ${dnsCheck.all_pass ? "text-rust-400" : "text-warn-400"}`}>
                          {dnsCheck.all_pass ? "All DNS records verified" : `${dnsCheck.checks.filter((c) => c.status === "pass").length}/${dnsCheck.checks.length} records verified`}
                        </p>
                        {dnsCheck.checks.map((c, i) => (
                          <div key={i} className="flex items-center gap-3 text-sm">
                            <div className={`w-2.5 h-2.5 rounded-full ${
                              c.status === "pass" ? "bg-rust-500" : c.status === "unknown" ? "bg-dark-500" : "bg-danger-400"
                            }`} />
                            <span className="font-mono text-dark-100 w-16">{c.type}</span>
                            {/* Three states, not two: a lookup we could not run is
                                not evidence the record is missing. */}
                            <span className={
                              c.status === "pass" ? "text-dark-200" : c.status === "unknown" ? "text-dark-300" : "text-danger-400"
                            }>
                              {c.status === "pass" ? "Verified" : c.status === "unknown" ? "Not checked" : "Missing or points elsewhere"}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}

                    {/* The structured verdict: which records are missing, what to
                        create, and why it matters. */}
                    <PrereqCallout prereq={dnsCheck?.prereq ?? null} className="mb-4" />

                    <p className="text-xs text-dark-200 mb-4">Add these records to your DNS provider for {selectedDomain.domain} to send and receive email properly.</p>

                    {/* PTR is set at the IP provider, not in the domain's zone,
                        so it is shown apart from the records above. Admin only:
                        the IP list is an admin route. */}
                    {isAdmin && effectiveSendIp && (
                      <div className={`mb-4 p-4 border text-xs ${effectiveSendIp.ptr ? "bg-dark-900 border-dark-500" : "bg-warn-500/10 border-warn-500/20"}`}>
                        <div className="flex items-center gap-2 mb-2">
                          <span className="px-2 py-0.5 text-xs font-medium bg-accent-500/15 text-accent-400">PTR</span>
                          <span className="text-dark-200">Reverse DNS of the sending IP - set at your IP provider (e.g. OVH), not in this zone</span>
                        </div>
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 font-mono">
                          <div><span className="text-dark-300">IP: </span><span className="text-dark-50">{effectiveSendIp.public_ip || effectiveSendIp.ip}</span></div>
                          <div><span className="text-dark-300">Current PTR: </span>{effectiveSendIp.ptr ? <span className="text-dark-50">{effectiveSendIp.ptr}</span> : <span className="text-warn-400">none</span>}</div>
                        </div>
                        {effectiveSendIp.ptr ? (
                          <p className="text-dark-300 mt-2">The PTR is used as the HELO name. It should resolve back to this IP (an A record for <span className="font-mono">{effectiveSendIp.ptr}</span>).</p>
                        ) : (
                          <p className="text-warn-400 mt-2">No reverse DNS (PTR): mail sent from this IP will likely be rejected. Set it at your provider (e.g. <span className="font-mono">mail.{selectedDomain.domain}</span>), then use Refresh PTR in <Link to="/ips" className="underline">IP Addresses</Link>.</p>
                        )}
                      </div>
                    )}
                    {dnsRecords.length === 0 ? (
                      <p className="text-dark-300 text-sm text-center py-8">No DNS records generated yet</p>
                    ) : (
                      <div className="space-y-3">
                        {dnsRecords.map((rec, i) => (
                          <div key={i} className="bg-dark-900 border border-dark-500 p-4">
                            <div className="flex items-center gap-2 mb-2">
                              <span className="px-2 py-0.5 text-xs font-medium bg-accent-500/15 text-accent-400">{rec.type}</span>
                              <span className="text-xs text-dark-200">{rec.description}</span>
                            </div>
                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs font-mono">
                              <div>
                                <span className="text-dark-300">Name: </span>
                                <span className="text-dark-50">{rec.name}</span>
                              </div>
                              <div>
                                <span className="text-dark-300">Value: </span>
                                <span className="text-dark-50 break-all">{rec.content}</span>
                              </div>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {/* Settings Tab - sending IP (admin only) */}
                {isAdmin && tab === "settings" && (
                  <div className="space-y-4">
                    <h3 className="text-xs text-dark-300 uppercase tracking-widest">Sending IP</h3>
                    <div className="bg-dark-900 border border-dark-500 p-4 text-sm">
                      <p className="text-dark-200">
                        Mail from <span className="font-mono text-dark-50">@{selectedDomain.domain}</span> currently leaves from{" "}
                        <span className="font-mono text-dark-50">{effectiveSendIpText}</span>
                      </p>
                      <p className="text-xs text-dark-300 mt-1">
                        {selectedDomain.send_ip_source === "forced"
                          ? "This IP is forced for this domain."
                          : selectedDomain.send_ip_source === "site"
                          ? `Automatic: it follows the IP of the website ${selectedDomain.domain}.`
                          : `Automatic: no website named ${selectedDomain.domain} with its own IP on this server, so the primary IP is used.`}
                      </p>
                      {effectiveSendIp && !effectiveSendIp.ptr && (
                        <p className="text-xs text-warn-400 mt-2">No reverse DNS (PTR) on this IP: mail sent from it will likely be rejected. Set it at your provider, then Refresh PTR in <Link to="/ips" className="underline">IP Addresses</Link>.</p>
                      )}
                    </div>
                    <div className="flex flex-wrap items-end gap-3">
                      <div className="flex-1 min-w-[16rem]">
                        <label className="block text-xs font-medium text-dark-100 mb-1">Sending IP</label>
                        <select value={sendIpId} onChange={(e) => { setSendIpId(e.target.value); setSendIpMessage(null); }} className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm bg-dark-800 font-mono focus:ring-2 focus:ring-accent-500 outline-none">
                          <option value="">Automatic (follows the website's IP)</option>
                          {serverIps.map((ip) => (
                            <option key={ip.id} value={ip.id}>{serverIpOptionLabel(ip)}</option>
                          ))}
                          {selectedDomain.send_ip_id && !serverIps.some((ip) => ip.id === selectedDomain.send_ip_id) && (
                            <option value={selectedDomain.send_ip_id}>{selectedDomain.effective_send_ip || selectedDomain.send_ip_id} (current)</option>
                          )}
                        </select>
                      </div>
                      <button onClick={handleSaveSendIp} disabled={savingSendIp || sendIpId === (selectedDomain.send_ip_id ?? "")} className="px-4 py-2 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600 disabled:opacity-50">
                        {savingSendIp ? "Saving..." : "Save"}
                      </button>
                    </div>
                    {sendIpMessage && (
                      <p className={`text-xs ${sendIpMessage.error ? "text-danger-400" : "text-rust-400"}`}>{sendIpMessage.text}</p>
                    )}
                    {relay?.configured && (
                      <p className="text-xs text-warn-400">
                        {relay.scope === "microsoft"
                          ? `An SMTP relay (${relay.relayhost}) handles mail to Microsoft consumer domains (Outlook.com, Hotmail, Live, MSN): those recipients see the relay's IP; other mail leaves from the IP chosen here.`
                          : `An SMTP relay is configured (${relay.relayhost}) for all outbound mail: recipients see the relay's IP, not the one chosen here.`}
                      </p>
                    )}
                    <div className="text-xs text-dark-400 space-y-1">
                      <p>The SPF record (<span className="font-mono">ip4:</span>) follows the sending IP; check the DNS Records tab after a change. The HELO name is the IP's PTR.</p>
                      <p>The IP is picked from the sender's domain: mail forwarded on behalf of an external sender leaves from the primary IP.</p>
                    </div>
                  </div>
                )}

                {/* Queue Tab */}
                {tab === "queue" && (
                  <div>
                    <div className="flex items-center justify-between mb-4">
                      <h3 className="text-xs text-dark-300 uppercase tracking-widest">Mail Queue</h3>
                      <div className="flex gap-2">
                        <button onClick={loadQueue} className="px-3 py-1.5 bg-dark-700 text-dark-100 rounded-lg text-xs font-medium hover:bg-dark-600">Refresh</button>
                        <button onClick={async () => {
                          try { await api.post("/mail/queue/flush", {}); loadQueue(); setMessage({ text: "Queue flushed", type: "success" }); }
                          catch (e) { setMessage({ text: e instanceof Error ? e.message : "Flush failed", type: "error" }); }
                        }} className="px-3 py-1.5 bg-rust-500 text-white rounded-lg text-xs font-medium hover:bg-rust-600">Flush All</button>
                      </div>
                    </div>
                    {queue.length === 0 ? (
                      <div className="text-center py-8">
                        <svg className="w-10 h-10 text-dark-300 mx-auto mb-2" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1}><path strokeLinecap="round" strokeLinejoin="round" d="M9 12.75 11.25 15 15 9.75M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z" /></svg>
                        <p className="text-dark-300 text-sm">Mail queue is empty</p>
                      </div>
                    ) : (
                      <div className="divide-y divide-dark-600">
                        {queue.map((item) => (
                          <div key={item.id} className="py-3 flex items-center justify-between">
                            <div className="min-w-0">
                              <span className="text-sm text-dark-50 font-mono block truncate">{item.sender} → {item.recipients}</span>
                              <span className="text-xs text-dark-300">{item.size} · {item.arrival_time} · {item.status}</span>
                            </div>
                            <button onClick={async () => {
                              try { await api.delete(`/mail/queue/${item.id}`); loadQueue(); setMessage({ text: "Message removed from queue", type: "success" }); }
                              catch (e) { setMessage({ text: e instanceof Error ? e.message : "Failed to remove", type: "error" }); }
                            }} className="p-1.5 text-dark-300 hover:text-danger-400 shrink-0 ml-2">
                              <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}><path strokeLinecap="round" strokeLinejoin="round" d="m14.74 9-.346 9m-4.788 0L9.26 9m9.968-3.21c.342.052.682.107 1.022.166m-1.022-.165L18.16 19.673a2.25 2.25 0 0 1-2.244 2.077H8.084a2.25 2.25 0 0 1-2.244-2.077L4.772 5.79m14.456 0a48.108 48.108 0 0 0-3.478-.397m-12 .562c.34-.059.68-.114 1.022-.165m0 0a48.11 48.11 0 0 1 3.478-.397m7.5 0v-.916c0-1.18-.91-2.164-2.09-2.201a51.964 51.964 0 0 0-3.32 0c-1.18.037-2.09 1.022-2.09 2.201v.916m7.5 0a48.667 48.667 0 0 0-7.5 0" /></svg>
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {/* Logs Tab */}
                {tab === "logs" && (
                  <div className="space-y-4">
                    <div className="flex justify-end">
                      <button onClick={loadMailLogs} className="px-3 py-1.5 bg-dark-700 text-dark-100 rounded text-xs font-medium hover:bg-dark-600">Refresh</button>
                    </div>
                    {!mailLogs && (
                      <div className="space-y-3 animate-pulse">
                        <div className="grid grid-cols-4 gap-3">
                          {[1,2,3,4].map(i => (
                            <div key={i} className="bg-dark-800 rounded-lg border border-dark-500 p-4">
                              <div className="h-3 bg-dark-700 rounded w-16 mx-auto mb-2" />
                              <div className="h-7 bg-dark-700 rounded w-12 mx-auto" />
                            </div>
                          ))}
                        </div>
                        <div className="bg-dark-800 rounded-lg border border-dark-500 p-4">
                          <div className="h-3 bg-dark-700 rounded w-32 mb-3" />
                          <div className="space-y-2">
                            {[1,2,3].map(i => <div key={i} className="h-4 bg-dark-700 rounded w-full" />)}
                          </div>
                        </div>
                      </div>
                    )}
                    {mailLogs && (
                      <>
                        <div className="grid grid-cols-4 gap-3">
                          {[
                            { label: "Sent", value: mailLogs.stats.sent, color: "text-rust-400" },
                            { label: "Received", value: mailLogs.stats.received, color: "text-accent-400" },
                            { label: "Bounced", value: mailLogs.stats.bounced, color: "text-warn-400" },
                            { label: "Rejected", value: mailLogs.stats.rejected, color: "text-danger-400" },
                          ].map(s => (
                            <div key={s.label} className="bg-dark-800 rounded-lg border border-dark-500 p-4 text-center">
                              <p className="text-xs text-dark-300 uppercase font-mono">{s.label}</p>
                              <p className={`text-2xl font-bold mt-1 ${s.color}`}>{s.value}</p>
                            </div>
                          ))}
                        </div>
                        <div className="bg-dark-800 rounded-lg border border-dark-500 overflow-hidden">
                          <div className="px-5 py-3 border-b border-dark-600">
                            <h3 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">Recent Activity</h3>
                          </div>
                          <div className="divide-y divide-dark-600 max-h-96 overflow-y-auto">
                            {mailLogs.recent.map((entry, i) => (
                              <div key={i} className="px-5 py-2 flex items-start gap-3">
                                <span className="text-xs text-dark-300 font-mono shrink-0 mt-0.5">{entry.time}</span>
                                <span className={`text-xs font-mono break-all ${entry.level === "error" ? "text-danger-400" : "text-dark-200"}`}>{entry.message}</span>
                              </div>
                            ))}
                            {mailLogs.recent.length === 0 && <p className="px-5 py-4 text-sm text-dark-300">No recent mail activity</p>}
                          </div>
                        </div>
                      </>
                    )}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
      </div>
    </div>
  );
}
