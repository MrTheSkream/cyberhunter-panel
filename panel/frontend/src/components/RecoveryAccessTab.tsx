import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { api } from "../api";
import { useServer } from "../context/ServerContext";
import ConfirmDialog from "./ConfirmDialog";
import {
  formatDateFr,
  isStale,
  parseAlertHours,
  splitLines,
  timeAgoFr,
  type RecoveryAccess,
  type RecoveryAccessUpdate,
  type RecoveryPasswordStatus,
  type RecoveryPath,
} from "../utils/recoveryAccess";

// "Accès de récupération": the read-only account an external NAS (Synology
// Active Backup for Business, ...) logs into over SSH to PULL backups with
// rsync. Admin-only - it is rendered inside the Backup Orchestrator, which
// already redirects anyone who is not an admin.
//
// It fetches on its own rather than through the orchestrator's loadAll: a
// failure here (older backend, agent down) must not hold the other tabs behind
// the page's loading gate or its error banner.

const INPUT =
  "w-full px-3 py-2 bg-dark-900 border border-dark-500 rounded-lg text-sm font-mono text-dark-50 focus:ring-2 focus:ring-accent-500 outline-none";
const LABEL = "block text-xs font-medium text-dark-100 mb-1 font-mono";
const CARD = "bg-dark-800 border border-dark-600 rounded-lg p-4 h-full flex flex-col";
const BTN_PRIMARY =
  "px-4 py-2 bg-rust-500 text-white rounded-lg text-sm font-medium font-mono hover:bg-rust-600 disabled:opacity-50 transition-colors";
const BTN_SECONDARY =
  "px-3 py-1 text-xs font-mono bg-dark-600 hover:bg-dark-500 text-dark-200 rounded disabled:opacity-50";
const BTN_DANGER =
  "px-3 py-1 text-xs font-mono bg-danger-500/10 text-danger-400 rounded hover:bg-danger-500/20 disabled:opacity-50";

type Msg = { text: string; type: "success" | "error" | "" };

interface FormState {
  enabled: boolean;
  username: string;
  paths: RecoveryPath[];
  allowedIps: string[];
  keysText: string;
  alertHours: string;
}

function toForm(a: RecoveryAccess): FormState {
  return {
    enabled: a.enabled,
    username: a.username || "nas-pull",
    paths: a.paths.length > 0 ? a.paths.map(p => ({ ...p })) : [{ name: "data", host_path: "" }],
    allowedIps: [...a.allowed_ips],
    // GET returns fingerprints only, never the key material, so the textarea
    // starts empty: what is typed here REPLACES the installed set on save.
    keysText: "",
    alertHours: a.alert_after_hours == null ? "" : String(a.alert_after_hours),
  };
}

const PASSWORD_BADGE: Record<RecoveryPasswordStatus, { label: string; cls: string }> = {
  set: { label: "défini", cls: "bg-rust-500/15 text-rust-400" },
  locked: { label: "verrouillé", cls: "bg-warn-500/15 text-warn-400" },
  none: { label: "aucun", cls: "bg-dark-600 text-dark-300" },
};

type Pending = "adopt" | "lock" | "disable" | "save-wipe-keys" | null;

export default function RecoveryAccessTab() {
  const { activeServer } = useServer();
  const [data, setData] = useState<RecoveryAccess | null>(null);
  const [loadError, setLoadError] = useState("");
  const [form, setForm] = useState<FormState | null>(null);
  const [message, setMessage] = useState<Msg>({ text: "", type: "" });
  const [busy, setBusy] = useState(false);
  const [pending, setPending] = useState<Pending>(null);
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");

  const messageRef = useRef<HTMLDivElement>(null);

  // The form is rebuilt from the server only on first load and after a call
  // that changes the configuration itself (PUT, adopt, DELETE). A refresh, or
  // a password change, updates the status but leaves edits in progress alone.
  const apply = useCallback((a: RecoveryAccess) => {
    setData(a);
    setForm(toForm(a));
  }, []);

  const load = useCallback(async (resetForm = false) => {
    try {
      const a = await api.get<RecoveryAccess>("/recovery-access");
      if (resetForm) apply(a); else setData(a);
      setLoadError("");
    } catch (e) {
      setLoadError(e instanceof Error ? e.message : "Chargement impossible");
    }
  }, [apply]);

  useEffect(() => { void load(true); }, [load]);

  // The Save button sits at the bottom of a long form while the banner is at
  // the top: bring the outcome into view instead of leaving it off-screen.
  useEffect(() => {
    if (message.text) messageRef.current?.scrollIntoView({ block: "nearest", behavior: "smooth" });
  }, [message]);

  const fail = (e: unknown, fallback: string) =>
    setMessage({ text: e instanceof Error ? e.message : fallback, type: "error" });

  // Same rule as Apps.tsx: the account lives on the server this page is scoped
  // to (X-Server-Id), which is the panel's own host only for the local server.
  const host = !activeServer || activeServer.is_local
    ? window.location.hostname
    : activeServer.ip_address ?? "";

  if (loadError && !data) {
    return (
      <div className="space-y-3">
        <div className="px-4 py-3 rounded-lg text-sm border font-mono bg-danger-500/10 text-danger-400 border-danger-500/20" role="alert">
          {loadError}
        </div>
        <button onClick={() => void load(true)} className={BTN_SECONDARY}>Réessayer</button>
      </div>
    );
  }
  if (!data || !form) {
    return <div className="p-8 text-center text-dark-300 font-mono">Chargement de l'accès de récupération...</div>;
  }

  const legacyPending = data.legacy_detected && !data.managed;
  const stale = isStale(data);
  const set = (patch: Partial<FormState>) => setForm({ ...form, ...patch });

  // ── Actions ──────────────────────────────────────────────────────────────

  const buildBody = (): RecoveryAccessUpdate | string => {
    const alert = parseAlertHours(form.alertHours);
    if (alert === undefined) return "Le délai d'alerte doit être un nombre entier d'heures (1 ou plus), ou vide.";
    const paths = form.paths
      .map(p => ({ name: p.name.trim(), host_path: p.host_path.trim() }))
      .filter(p => p.name !== "" || p.host_path !== "");
    if (form.enabled && paths.length === 0) return "Ajoutez au moins un chemin exposé.";
    if (paths.some(p => p.name === "" || p.host_path === "")) return "Chaque chemin doit avoir un nom et un chemin sur le serveur.";
    return {
      enabled: form.enabled,
      username: form.username.trim(),
      paths,
      allowed_ips: form.allowedIps.map(ip => ip.trim()).filter(ip => ip !== ""),
      ssh_public_keys: splitLines(form.keysText),
      alert_after_hours: alert,
    };
  };

  const save = async (confirmedWipe = false) => {
    const body = buildBody();
    if (typeof body === "string") {
      setMessage({ text: body, type: "error" });
      return;
    }
    if (!confirmedWipe && body.ssh_public_keys.length === 0 && data.ssh_keys.length > 0) {
      setPending("save-wipe-keys");
      return;
    }
    setPending(null);
    setBusy(true);
    try {
      const a = await api.put<RecoveryAccess>("/recovery-access", body);
      apply(a);
      setMessage({ text: "Accès de récupération enregistré.", type: "success" });
    } catch (e) {
      fail(e, "Enregistrement impossible");
    } finally {
      setBusy(false);
    }
  };

  const adopt = async () => {
    setPending(null);
    setBusy(true);
    try {
      const a = await api.post<RecoveryAccess>("/recovery-access/adopt");
      apply(a);
      setMessage({ text: "Configuration adoptée : elle est désormais gérée par le panel.", type: "success" });
    } catch (e) {
      fail(e, "Adoption impossible");
    } finally {
      setBusy(false);
    }
  };

  const setPassword = async (e: FormEvent) => {
    e.preventDefault();
    if (pw === "" || pw !== pw2) {
      setMessage({ text: pw === "" ? "Saisissez un mot de passe." : "Les deux mots de passe ne correspondent pas.", type: "error" });
      return;
    }
    // Out of component state before the request even starts.
    const password = pw;
    setPw("");
    setPw2("");
    setBusy(true);
    try {
      await api.post("/recovery-access/password", { password });
      setMessage({ text: "Mot de passe défini.", type: "success" });
      await load();
    } catch (err) {
      // The message comes from the backend; the password itself is never
      // included in it, logged, or kept.
      fail(err, "Impossible de définir le mot de passe");
    } finally {
      setBusy(false);
    }
  };

  const lock = async () => {
    setPending(null);
    setBusy(true);
    try {
      await api.post("/recovery-access/password/lock");
      setMessage({ text: "Mot de passe verrouillé.", type: "success" });
      await load();
    } catch (e) {
      fail(e, "Verrouillage impossible");
    } finally {
      setBusy(false);
    }
  };

  const disable = async () => {
    setPending(null);
    setBusy(true);
    try {
      await api.delete("/recovery-access");
      setMessage({ text: "Accès de récupération désactivé.", type: "success" });
      await load(true);
    } catch (e) {
      fail(e, "Désactivation impossible");
    } finally {
      setBusy(false);
    }
  };

  // ── Render ───────────────────────────────────────────────────────────────

  const nasPath = `/${(form.paths[0]?.name || data.paths[0]?.name || "data").trim()}`;
  const pwBadge = PASSWORD_BADGE[data.password_status] ?? PASSWORD_BADGE.none;

  return (
    <div className="space-y-4">
      {pending === "adopt" && (
        <ConfirmDialog
          label={"Adopter la configuration manuelle dans le panel ?\n\nLes fichiers sshd et sudoers ainsi que le script d'accès seront réécrits par le panel, en une seule étape. Le mot de passe actuel du compte est conservé."}
          confirmLabel="Adopter"
          cancelLabel="Annuler"
          tone="warn"
          onConfirm={() => void adopt()}
          onCancel={() => setPending(null)}
        />
      )}
      {pending === "lock" && (
        <ConfirmDialog
          label={"Verrouiller le mot de passe ?\n\nLe NAS ne pourra plus se connecter par mot de passe, seulement avec une clé SSH."}
          confirmLabel="Verrouiller"
          cancelLabel="Annuler"
          tone="warn"
          onConfirm={() => void lock()}
          onCancel={() => setPending(null)}
        />
      )}
      {pending === "disable" && (
        <ConfirmDialog
          label={"Désactiver l'accès de récupération ?\n\nLa configuration sshd, sudoers et le script d'accès sont retirés et le mot de passe du compte est verrouillé. Le compte Linux et son répertoire sont conservés. Le NAS ne pourra plus récupérer de sauvegarde."}
          confirmLabel="Désactiver"
          cancelLabel="Annuler"
          onConfirm={() => void disable()}
          onCancel={() => setPending(null)}
        />
      )}
      {pending === "save-wipe-keys" && (
        <ConfirmDialog
          label={`Le champ des clés SSH est vide : enregistrer supprimera ${data.ssh_keys.length === 1 ? "la clé installée" : `les ${data.ssh_keys.length} clés installées`}.\n\nPour les conserver, recollez-les dans le champ avant d'enregistrer.`}
          confirmLabel="Enregistrer sans clé"
          cancelLabel="Annuler"
          tone="warn"
          onConfirm={() => void save(true)}
          onCancel={() => setPending(null)}
        />
      )}

      {message.text && (
        <div ref={messageRef} className={`px-4 py-3 rounded-lg text-sm border font-mono ${
          message.type === "success"
            ? "bg-rust-500/10 text-rust-400 border-rust-500/20"
            : "bg-danger-500/10 text-danger-400 border-danger-500/20"
        }`} role="alert">{message.text}</div>
      )}

      {/* Status header */}
      <div className="bg-dark-800 border border-dark-600 rounded-lg p-4">
        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <h3 className="text-sm font-medium text-dark-100">Accès de récupération</h3>
              <span className={`px-2 py-0.5 text-[10px] font-mono uppercase rounded ${
                data.enabled ? "bg-rust-500/15 text-rust-400" : "bg-dark-600 text-dark-300"
              }`}>{data.enabled ? "Activé" : "Désactivé"}</span>
              <span className={`px-2 py-0.5 text-[10px] font-mono uppercase rounded ${
                data.managed ? "bg-accent-500/15 text-accent-400" : "bg-dark-600 text-dark-300"
              }`}>{data.managed ? "Géré par le panel" : "Non géré par le panel"}</span>
            </div>
            <p className="text-xs text-dark-300 mt-1">
              Compte SSH en lecture seule qu'un NAS externe (Synology Active Backup for Business...)
              utilise pour récupérer les sauvegardes de ce serveur avec rsync.
            </p>
            <p className="text-xs text-dark-200 mt-2 font-mono">
              Dernière récupération :{" "}
              {data.last_pull ? (
                <span title={`${formatDateFr(data.last_pull.at)}\n${data.last_pull.command}`} className="text-dark-50 cursor-help">
                  {timeAgoFr(data.last_pull.at)}
                </span>
              ) : (
                <span className="text-dark-400">aucune</span>
              )}
            </p>
            {data.last_pull && (
              <p className="text-[10px] text-dark-400 font-mono mt-0.5 break-all">{data.last_pull.command}</p>
            )}
            {stale && (
              <p className="text-xs text-warn-400 mt-2" role="status">
                {data.last_pull
                  ? `Aucune récupération depuis plus de ${data.alert_after_hours} h : vérifiez la tâche côté NAS.`
                  : "Aucune récupération enregistrée pour l'instant : vérifiez la tâche côté NAS."}
              </p>
            )}
          </div>
          {(data.enabled || data.managed) && (
            <button onClick={() => setPending("disable")} disabled={busy || legacyPending} className={`${BTN_DANGER} shrink-0`}>
              Désactiver l'accès
            </button>
          )}
        </div>
      </div>

      {/* Legacy banner */}
      {legacyPending && (
        <div className="px-4 py-3 rounded-lg border bg-warn-500/10 border-warn-500/20 flex flex-col sm:flex-row sm:items-center justify-between gap-3" role="status">
          <p className="text-sm text-warn-400">
            Une configuration manuelle de cet accès a été trouvée sur le serveur. Adoptez-la pour que le
            panel la gère : ses réglages actuels (compte, chemins) sont repris et le mot de passe est conservé.
            Tant qu'elle n'est pas adoptée, elle ne peut pas être modifiée ici.
          </p>
          <button onClick={() => setPending("adopt")} disabled={busy} className={`${BTN_PRIMARY} shrink-0`}>
            Adopter dans le panel
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-stretch">
        {/* Configuration */}
        <form
          className={`${CARD} space-y-4`}
          onSubmit={e => { e.preventDefault(); void save(); }}
          aria-label="Configuration de l'accès de récupération"
        >
          <fieldset disabled={legacyPending || busy} className="space-y-4 disabled:opacity-60">
            <div className="flex items-center justify-between gap-3">
              <h3 className="text-sm font-medium text-dark-100">Configuration</h3>
              <div className="flex items-center gap-2">
                <span className="text-xs text-dark-200">Accès activé</span>
                <button
                  type="button"
                  role="switch"
                  aria-checked={form.enabled}
                  aria-label="Accès activé"
                  onClick={() => set({ enabled: !form.enabled })}
                  className={`shrink-0 relative inline-flex h-6 w-11 items-center rounded-full transition-colors ${
                    form.enabled ? "bg-rust-500" : "bg-dark-600"
                  }`}
                >
                  <span className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
                    form.enabled ? "translate-x-6" : "translate-x-1"
                  }`} />
                </button>
              </div>
            </div>

            <div>
              <label className={LABEL} htmlFor="ra-username">Nom d'utilisateur</label>
              <input id="ra-username" value={form.username} onChange={e => set({ username: e.target.value })}
                placeholder="nas-pull" autoComplete="off" spellCheck={false} className={INPUT} />
            </div>

            <div>
              <span className={LABEL}>Chemins exposés (lecture seule)</span>
              <div className="space-y-2">
                {form.paths.map((p, i) => (
                  <div key={i} className="space-y-1">
                    <div className="flex gap-2">
                      <input aria-label={`Nom du chemin ${i + 1}`} value={p.name} placeholder="data"
                        onChange={e => set({ paths: form.paths.map((q, j) => j === i ? { ...q, name: e.target.value } : q) })}
                        spellCheck={false} className={`${INPUT} w-1/3`} />
                      <input aria-label={`Chemin sur le serveur ${i + 1}`} value={p.host_path} placeholder="/var/backups/dockpanel"
                        onChange={e => set({ paths: form.paths.map((q, j) => j === i ? { ...q, host_path: e.target.value } : q) })}
                        spellCheck={false} className={INPUT} />
                      <button type="button" aria-label={`Retirer le chemin ${i + 1}`}
                        onClick={() => set({ paths: form.paths.filter((_, j) => j !== i) })}
                        className={BTN_DANGER}>Retirer</button>
                    </div>
                    <p className="text-[10px] text-dark-300 font-mono">
                      visible côté NAS sous /{p.name.trim() || "<nom>"}
                      {i === 0 && " - répertoire de départ de la connexion"}
                    </p>
                  </div>
                ))}
                <button type="button" onClick={() => set({ paths: [...form.paths, { name: "", host_path: "" }] })}
                  className={BTN_SECONDARY}>Ajouter un chemin</button>
              </div>
            </div>

            <div>
              <span className={LABEL}>Adresses IP autorisées</span>
              <div className="space-y-2">
                {form.allowedIps.map((ip, i) => (
                  <div key={i} className="flex gap-2">
                    <input aria-label={`Adresse IP autorisée ${i + 1}`} value={ip} placeholder="203.0.113.10 ou 10.0.0.0/24"
                      onChange={e => set({ allowedIps: form.allowedIps.map((q, j) => j === i ? e.target.value : q) })}
                      spellCheck={false} className={INPUT} />
                    <button type="button" aria-label={`Retirer l'adresse ${i + 1}`}
                      onClick={() => set({ allowedIps: form.allowedIps.filter((_, j) => j !== i) })}
                      className={BTN_DANGER}>Retirer</button>
                  </div>
                ))}
                {form.allowedIps.filter(ip => ip.trim() !== "").length === 0 && (
                  <p className="text-xs text-warn-400" role="status">
                    Toute adresse IP peut tenter de se connecter. Indiquez l'adresse publique du NAS pour
                    restreindre l'accès.
                  </p>
                )}
                <button type="button" onClick={() => set({ allowedIps: [...form.allowedIps, ""] })}
                  className={BTN_SECONDARY}>Ajouter une adresse</button>
              </div>
            </div>

            <div>
              <label className={LABEL} htmlFor="ra-keys">Clés publiques SSH (une par ligne)</label>
              {data.ssh_keys.length > 0 && (
                <ul className="mb-2 space-y-1">
                  {data.ssh_keys.map(k => (
                    <li key={k.fingerprint} className="text-[11px] font-mono text-dark-200 break-all">
                      {k.fingerprint}{k.comment && <span className="text-dark-400"> {k.comment}</span>}
                    </li>
                  ))}
                </ul>
              )}
              <textarea id="ra-keys" rows={3} value={form.keysText} onChange={e => set({ keysText: e.target.value })}
                placeholder="ssh-ed25519 AAAA... nas@synology" spellCheck={false} className={INPUT} />
              <p className="text-[10px] text-dark-300 mt-1 font-mono">
                Les clés saisies remplacent les clés installées. Le panel n'affiche que leurs empreintes :
                pour garder une clé existante, recollez-la ici.
              </p>
            </div>

            <div>
              <label className={LABEL} htmlFor="ra-alert">Alerte si aucune récupération depuis (heures)</label>
              <input id="ra-alert" inputMode="numeric" value={form.alertHours}
                onChange={e => set({ alertHours: e.target.value })} placeholder="pas d'alerte" className={`${INPUT} max-w-[12rem]`} />
              <p className="text-[10px] text-dark-300 mt-1 font-mono">Vide = pas d'alerte.</p>
            </div>

            <div className="flex justify-end pt-1">
              <button type="submit" className={BTN_PRIMARY}>{busy ? "Enregistrement..." : "Enregistrer"}</button>
            </div>
          </fieldset>
        </form>

        <div className="flex flex-col gap-4">
          {/* Password */}
          <div className={CARD}>
            <div className="flex items-center justify-between gap-3 mb-3">
              <h3 className="text-sm font-medium text-dark-100">Mot de passe</h3>
              <span className={`px-2 py-0.5 text-[10px] font-mono uppercase rounded ${pwBadge.cls}`}>{pwBadge.label}</span>
            </div>
            <p className="text-xs text-dark-300 mb-3">
              Active Backup for Business s'authentifie par mot de passe. Il n'est ni stocké ni affiché par
              le panel : il est transmis directement au système.
            </p>
            {data.allowed_ips.length === 0 && (data.password_status === "set" || pw !== "") && (
              <p className="text-xs text-warn-400 mb-3" role="status">
                Aucune adresse IP n'est restreinte : ce mot de passe peut être essayé depuis n'importe quelle
                adresse. Indiquez l'adresse publique du NAS dans les paramètres.
              </p>
            )}
            <form onSubmit={e => void setPassword(e)} className="space-y-2" aria-label="Définir le mot de passe">
              <fieldset disabled={legacyPending || busy} className="space-y-2 disabled:opacity-60">
                <input type="password" aria-label="Nouveau mot de passe" placeholder="Nouveau mot de passe"
                  autoComplete="new-password" value={pw} onChange={e => setPw(e.target.value)} className={INPUT} />
                <input type="password" aria-label="Confirmer le mot de passe" placeholder="Confirmer le mot de passe"
                  autoComplete="new-password" value={pw2} onChange={e => setPw2(e.target.value)} className={INPUT} />
                <div className="flex justify-end gap-2">
                  {data.password_status === "set" && (
                    <button type="button" onClick={() => setPending("lock")} className={BTN_DANGER}>Verrouiller</button>
                  )}
                  <button type="submit" className={BTN_PRIMARY}>Définir le mot de passe</button>
                </div>
              </fieldset>
            </form>
          </div>

          {/* Connection help */}
          <div className={CARD}>
            <h3 className="text-sm font-medium text-dark-100 mb-3">Paramètres à saisir dans le NAS</h3>
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs font-mono">
              <dt className="text-dark-300">Serveur</dt>
              <dd className="text-dark-50 break-all">{host || "(adresse du serveur)"}</dd>
              <dt className="text-dark-300">Port</dt>
              <dd className="text-dark-50">22</dd>
              <dt className="text-dark-300">Utilisateur</dt>
              <dd className="text-dark-50">{data.username || form.username}</dd>
              <dt className="text-dark-300">Authentification</dt>
              <dd className="text-dark-50">{data.password_status === "set" ? "mot de passe ou clé SSH" : "clé SSH"}</dd>
              <dt className="text-dark-300">Dossier source</dt>
              <dd className="text-dark-50">{nasPath}</dd>
            </dl>
            <p className="text-[10px] text-dark-300 mt-3 font-mono">
              Dans Active Backup for Business : tâche « Serveur de fichiers », type rsync, mode lecture seule
              (le serveur refuse toute écriture ou suppression).
            </p>
          </div>
        </div>
      </div>

      {/* Recent events */}
      <div className="bg-dark-800 border border-dark-600 rounded-lg p-4">
        <div className="flex items-center justify-between gap-3 mb-3">
          <h3 className="text-sm font-medium text-dark-100">Événements récents</h3>
          <button onClick={() => void load()} disabled={busy} className={BTN_SECONDARY}>Actualiser</button>
        </div>
        {data.recent_events.length === 0 ? (
          <p className="text-xs text-dark-400 font-mono">Aucun événement.</p>
        ) : (
          <ul className="space-y-1 max-h-80 overflow-y-auto">
            {[...data.recent_events]
              .sort((a, b) => new Date(b.at).getTime() - new Date(a.at).getTime())
              .map((ev, i) => (
                <li key={`${ev.at}-${i}`} className="text-[11px] font-mono flex gap-3">
                  <span className="text-dark-400 shrink-0" title={ev.at}>{formatDateFr(ev.at)}</span>
                  <span className="text-dark-100 break-all">{ev.message}</span>
                </li>
              ))}
          </ul>
        )}
      </div>
    </div>
  );
}
