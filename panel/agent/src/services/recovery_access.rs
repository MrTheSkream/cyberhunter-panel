//! "Accès de récupération": a restricted Linux account an external NAS
//! (Synology Active Backup for Business) uses to PULL backups over SSH with
//! rsync, read-only, inside a bubblewrap jail.
//!
//! This productizes a setup that was first built by hand (`nas-pull`):
//!
//! * one sshd `Match User <u>` block ([`DROPIN`]) - ForceCommand, no
//!   forwarding/TTY/tunnel, `PasswordAuthentication yes` only while the account
//!   actually has a password, `AllowUsers <u>@<ip>` when the source addresses
//!   are restricted, and an `AuthorizedKeysFile` the panel owns;
//! * a sudoers rule ([`SUDOERS`]) letting that account run exactly one root
//!   wrapper ([`WRAPPER`]) through a forced-command shell ([`SHELL`]);
//! * the wrapper accepts only `rsync --server --sender ...` (the legacy filter,
//!   unchanged), and execs it in bwrap with the configured folders bound
//!   read-only. Its bind list and journal tag come from a root-owned config
//!   file ([`WRAPPER_CONF`]) - no request value is ever interpolated into a
//!   script.
//!
//! Every write is transactional: the files are staged under
//! `/var/lib/dockpanel`, then ONE fixed root script ([`APPLY_SCRIPT`]) backs
//! up whatever is in place (the legacy hand-made files included), installs,
//! and validates with `visudo -cf` and `sshd -t` plus an `sshd -T` read-back of
//! the effective ForceCommand. Any failure restores the previous files before
//! sshd is ever reloaded, so a bad configuration cannot lock anyone out.
//!
//! The agent runs under `ProtectSystem=strict` + `ProtectHome=yes`: sudoers.d,
//! /usr/local and /home are not writable (or not even visible) from here, so
//! the install, the path resolution (`realpath`), `useradd` and `chpasswd`
//! go through [`safe_command_unsandboxed`], the same escape as
//! `sftp_accounts`. Keys live in `/etc/ssh/dockpanel-recovery/authorized_keys`
//! (root-owned, readable by sshd as the user), not in the user's home: the
//! panel can read and write it from the sandbox, the account itself can never
//! edit it, and the keys become inert the moment the Match block is removed.

use crate::safe_cmd::{safe_command, safe_command_unsandboxed};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

// ── Panel-managed files ────────────────────────────────────────────────

pub const DROPIN: &str = "/etc/ssh/sshd_config.d/98-dockpanel-recovery.conf";
/// No `.` in the name: sudo silently skips sudoers.d entries that contain one.
pub const SUDOERS: &str = "/etc/sudoers.d/dockpanel-recovery";
pub const SHELL: &str = "/usr/local/bin/dockpanel-recovery-shell";
pub const WRAPPER: &str = "/usr/local/sbin/dockpanel-recovery-rsync";
pub const KEYS_DIR: &str = "/etc/ssh/dockpanel-recovery";
pub const KEYS_FILE: &str = "/etc/ssh/dockpanel-recovery/authorized_keys";
pub const CONF_DIR: &str = "/etc/dockpanel/recovery-access";
/// Bind list + journal tag read by the wrapper.
pub const WRAPPER_CONF: &str = "/etc/dockpanel/recovery-access/wrapper.conf";
/// The account the panel created or adopted. Survives a disable, so that
/// re-enabling the same account is not refused as "an existing account".
pub const MANAGED_USER_FILE: &str = "/etc/dockpanel/recovery-access/account";
/// Where files are staged before the root script installs them.
const STAGE_ROOT: &str = "/var/lib/dockpanel/recovery-access";
const BWRAP: &str = "/usr/bin/bwrap";

// ── The hand-made setup this feature adopts ────────────────────────────

pub const LEGACY_DROPIN: &str = "/etc/ssh/sshd_config.d/98-nas-pull.conf";
pub const LEGACY_SUDOERS: &str = "/etc/sudoers.d/nas-pull";
pub const LEGACY_SHELL: &str = "/usr/local/bin/nas-pull-shell";
pub const LEGACY_WRAPPER: &str = "/usr/local/sbin/nas-pull-rrsync";
pub const LEGACY_FILES: [&str; 4] = [LEGACY_DROPIN, LEGACY_SUDOERS, LEGACY_SHELL, LEGACY_WRAPPER];

const MARKER: &str = "# Managed by CyberHunter - Panel (Accès de récupération). Do not edit by hand.";

/// Accounts a recovery account may never be, existing on this box or not.
const RESERVED_USERNAMES: &[&str] = &[
    "root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news", "uucp",
    "proxy", "www-data", "backup", "list", "irc", "gnats", "nobody", "nogroup", "sshd",
    "messagebus", "syslog", "systemd-network", "systemd-resolve", "systemd-timesync", "_apt",
    "nginx", "apache", "apache2", "httpd", "postfix", "dovecot", "vmail", "mysql", "mariadb",
    "postgres", "docker", "ftp", "sftp", "admin", "administrator", "dockpanel", "cyberhunter",
    "ubuntu", "debian", "operator", "sftp_sites",
];


pub const MAX_PATHS: usize = 16;
pub const MAX_IPS: usize = 64;
pub const MAX_KEYS: usize = 32;

// ── Request types ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PathSpec {
    pub name: String,
    pub host_path: String,
}

/// What `apply` installs. No `Debug`-printed secrets here: keys are public.
#[derive(Debug, Clone, Deserialize)]
pub struct ApplyRequest {
    pub username: String,
    pub paths: Vec<PathSpec>,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub ssh_public_keys: Vec<String>,
}

/// A refusal the caller can act on (4xx), or a failure inside the box.
#[derive(Debug)]
pub enum RaError {
    /// 400: a value does not pass validation.
    Invalid(String),
    /// 409: the box is not in a state that allows this (legacy not adopted…).
    Conflict(String),
    /// 422: the new configuration was refused by sshd/visudo and the previous
    /// files were restored.
    Rejected(String),
    /// 500.
    Failed(String),
}

impl RaError {
    pub fn message(&self) -> &str {
        match self {
            RaError::Invalid(m) | RaError::Conflict(m) | RaError::Rejected(m) | RaError::Failed(m) => m,
        }
    }
}

// ── Validation (pure) ──────────────────────────────────────────────────

/// `^[a-z_][a-z0-9_-]{0,31}$`, not a reserved name.
pub fn validate_username(name: &str) -> Result<(), String> {
    let b = name.as_bytes();
    let shape = !b.is_empty()
        && b.len() <= 32
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b[1..].iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'));
    if !shape {
        return Err(format!(
            "Nom de compte invalide « {} » : lettres minuscules, chiffres, « _ » et « - », 32 caractères au plus, commençant par une lettre ou « _ ».",
            printable(name)
        ));
    }
    if RESERVED_USERNAMES.contains(&name) {
        return Err(format!("Le nom de compte « {name} » est réservé au système."));
    }
    Ok(())
}

/// A display-safe, bounded copy of a refused value (no control characters).
fn printable(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(80).collect()
}

/// Parse one allowed source: an address, or a CIDR network whose host bits
/// are zero. Returns the canonical spelling.
pub fn parse_ip_or_cidr(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    let bad = || format!("Adresse IP ou réseau invalide : « {} ».", printable(s));
    if s.is_empty() {
        return Err(bad());
    }
    match s.split_once('/') {
        None => s.parse::<IpAddr>().map(|ip| ip.to_string()).map_err(|_| bad()),
        Some((addr, prefix)) => {
            let ip: IpAddr = addr.parse().map_err(|_| bad())?;
            if prefix.is_empty() || !prefix.bytes().all(|c| c.is_ascii_digit()) || prefix.len() > 3 {
                return Err(bad());
            }
            let p: u8 = prefix.parse().map_err(|_| bad())?;
            let net = match ip {
                IpAddr::V4(v4) => {
                    if p > 32 {
                        return Err(bad());
                    }
                    let bits = u32::from(v4);
                    let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
                    IpAddr::V4((bits & mask).into())
                }
                IpAddr::V6(v6) => {
                    if p > 128 {
                        return Err(bad());
                    }
                    let bits = u128::from(v6);
                    let mask = if p == 0 { 0 } else { u128::MAX << (128 - p) };
                    IpAddr::V6((bits & mask).into())
                }
            };
            if net != ip {
                return Err(format!(
                    "« {} » n'est pas une adresse de réseau (attendu {net}/{p}).",
                    printable(s)
                ));
            }
            Ok(format!("{ip}/{p}"))
        }
    }
}

pub fn validate_ips(ips: &[String]) -> Result<Vec<String>, String> {
    if ips.len() > MAX_IPS {
        return Err(format!("Au plus {MAX_IPS} adresses autorisées."));
    }
    let mut out: Vec<String> = Vec::new();
    for raw in ips {
        let ip = parse_ip_or_cidr(raw)?;
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    Ok(out)
}

fn valid_path_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 32 && n.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

/// The characters a host path may contain - the wrapper's config is parsed
/// by `sh`, so the alphabet is closed rather than escaped.
fn valid_path_chars(p: &str) -> bool {
    p.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'@' | b'+' | b'-'))
}

/// Host directories that may never be exposed, nor anything under them, nor
/// any ancestor of them (binding `/var` would expose `/var/lib/dockpanel`).
/// Kept identical to the backend's copy (a backend test compares them).
pub const FORBIDDEN_TREES: &[&str] = &[
    "/etc", "/root", "/proc", "/sys", "/dev", "/boot", "/run", "/var/run",
    "/var/lib/dockpanel", "/opt/dockpanel", "/opt/dockpanel-uterm",
    "/var/lib/docker", "/var/lib/containerd", "/var/lib/mysql", "/var/lib/postgresql",
    "/var/log", "/var/spool", "/var/mail", "/usr", "/bin", "/sbin", "/lib", "/lib32",
    "/lib64", "/libx32", "/snap", "/lost+found",
];

/// Directories that may not be exposed THEMSELVES (nor an ancestor), while a
/// folder under them may: `/var/backups/dockpanel`, `/home/bastien/projects`.
/// Also refused: a direct child of `/home` (a whole home holds `.ssh`) and any
/// path through a `.ssh` or `.gnupg` directory.
pub const FORBIDDEN_EXACT: &[&str] = &["/home", "/var/backups", "/var/lib", "/opt", "/srv", "/mnt", "/media"];

/// `true` when exposing `canonical` would expose a forbidden directory. The
/// wrapper's `forbidden()` shell function applies the same rules at pull time.
pub fn host_path_forbidden(canonical: &str) -> bool {
    if canonical == "/" {
        return true;
    }
    let under = |p: &str, root: &str| p == root || p.starts_with(&format!("{root}/"));
    if FORBIDDEN_TREES.iter().any(|root| under(canonical, root) || under(root, canonical)) {
        return true;
    }
    if FORBIDDEN_EXACT.iter().any(|root| under(root, canonical)) {
        return true;
    }
    if let Some(rest) = canonical.strip_prefix("/home/") {
        if !rest.contains('/') {
            return true;
        }
    }
    canonical.split('/').any(|c| c == ".ssh" || c == ".gnupg")
}

/// Shape checks that need no filesystem (the agent then resolves each path).
pub fn validate_paths_lexical(paths: &[PathSpec]) -> Result<(), String> {
    if paths.is_empty() {
        return Err("Indiquez au moins un dossier à exposer.".into());
    }
    if paths.len() > MAX_PATHS {
        return Err(format!("Au plus {MAX_PATHS} dossiers exposés."));
    }
    let mut seen: Vec<&str> = Vec::new();
    for p in paths {
        if !valid_path_name(&p.name) {
            return Err(format!(
                "Nom de dossier invalide « {} » : lettres minuscules, chiffres, « _ » et « - » (32 au plus).",
                printable(&p.name)
            ));
        }
        if matches!(p.name.as_str(), "usr" | "bin" | "sbin" | "lib" | "lib64" | "proc" | "dev" | "tmp") {
            return Err(format!("Le nom « {} » est réservé dans l'environnement isolé.", p.name));
        }
        if seen.contains(&p.name.as_str()) {
            return Err(format!("Le nom de dossier « {} » est utilisé deux fois.", p.name));
        }
        seen.push(&p.name);
        let hp = p.host_path.as_str();
        if !hp.starts_with('/') {
            return Err(format!("Le chemin « {} » doit être absolu.", printable(hp)));
        }
        if hp.len() > 255 || !valid_path_chars(hp) {
            return Err(format!(
                "Le chemin « {} » contient des caractères non autorisés (lettres, chiffres, . _ / @ + - uniquement).",
                printable(hp)
            ));
        }
        if hp.split('/').any(|c| c == "..") {
            return Err(format!("Le chemin « {} » ne doit pas contenir « .. ».", printable(hp)));
        }
        let trimmed = hp.trim_end_matches('/');
        if host_path_forbidden(if trimmed.is_empty() { "/" } else { trimmed }) {
            return Err(format!("Le chemin « {} » ne peut pas être exposé (dossier système ou du panel).", printable(hp)));
        }
    }
    Ok(())
}

// ── SSH public keys ────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PublicKey {
    pub kind: String,
    pub blob_b64: String,
    pub comment: String,
    pub fingerprint: String,
}

fn read_ssh_string(buf: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let len = u32::from_be_bytes(buf.get(*pos..*pos + 4)?.try_into().ok()?) as usize;
    *pos += 4;
    let v = buf.get(*pos..*pos + len)?.to_vec();
    *pos += len;
    Some(v)
}

pub fn fingerprint(blob: &[u8]) -> String {
    use base64::Engine;
    use sha2::Digest;
    let digest = sha2::Sha256::digest(blob);
    format!("SHA256:{}", base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest))
}

/// Parse a public key line `<type> <base64> [comment]` (no options: the panel
/// sets them). Accepts ssh-ed25519, ssh-rsa (2048 bits and more) and the
/// three NIST ecdsa curves; the blob's embedded type must match.
pub fn parse_public_key(raw: &str) -> Result<PublicKey, String> {
    use base64::Engine;
    let line = raw.trim();
    let bad = |why: &str| format!("Clé SSH invalide ({why}).");
    if line.is_empty() {
        return Err(bad("vide"));
    }
    if line.chars().any(|c| c.is_control()) {
        return Err(bad("caractères de contrôle"));
    }
    let mut parts = line.splitn(3, char::is_whitespace);
    let kind = parts.next().unwrap_or_default();
    let b64 = parts.next().map(str::trim).unwrap_or_default();
    let comment = parts.next().map(str::trim).unwrap_or_default();
    let allowed = ["ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"];
    if !allowed.contains(&kind) {
        return Err(bad("type non pris en charge : ssh-ed25519, ssh-rsa ou ecdsa uniquement, sans options"));
    }
    if b64.is_empty() || b64.len() > 4096 {
        return Err(bad("contenu manquant"));
    }
    let blob = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| bad("base64 illisible"))?;
    let mut pos = 0;
    let inner = read_ssh_string(&blob, &mut pos).ok_or_else(|| bad("structure"))?;
    if inner != kind.as_bytes() {
        return Err(bad("le type annoncé ne correspond pas au contenu"));
    }
    match kind {
        "ssh-ed25519" => {
            let pk = read_ssh_string(&blob, &mut pos).ok_or_else(|| bad("structure"))?;
            if pk.len() != 32 || pos != blob.len() {
                return Err(bad("structure ed25519"));
            }
        }
        "ssh-rsa" => {
            let _e = read_ssh_string(&blob, &mut pos).ok_or_else(|| bad("structure"))?;
            let n = read_ssh_string(&blob, &mut pos).ok_or_else(|| bad("structure"))?;
            let significant = n.iter().skip_while(|b| **b == 0).count();
            if pos != blob.len() {
                return Err(bad("structure rsa"));
            }
            if significant * 8 < 2048 {
                return Err(bad("clé RSA trop courte, 2048 bits minimum"));
            }
        }
        _ => {
            let curve = read_ssh_string(&blob, &mut pos).ok_or_else(|| bad("structure"))?;
            let q = read_ssh_string(&blob, &mut pos).ok_or_else(|| bad("structure"))?;
            if !kind.ends_with(std::str::from_utf8(&curve).unwrap_or("?")) || q.is_empty() || pos != blob.len() {
                return Err(bad("structure ecdsa"));
            }
        }
    }
    if comment.len() > 200 {
        return Err(bad("commentaire trop long"));
    }
    Ok(PublicKey {
        kind: kind.to_string(),
        blob_b64: b64.to_string(),
        comment: comment.to_string(),
        fingerprint: fingerprint(&blob),
    })
}

pub fn validate_keys(keys: &[String]) -> Result<Vec<PublicKey>, String> {
    if keys.len() > MAX_KEYS {
        return Err(format!("Au plus {MAX_KEYS} clés SSH."));
    }
    let mut out: Vec<PublicKey> = Vec::new();
    for k in keys {
        let pk = parse_public_key(k)?;
        if !out.iter().any(|o| o.fingerprint == pk.fingerprint) {
            out.push(pk);
        }
    }
    Ok(out)
}

// ── File generation (pure) ─────────────────────────────────────────────

/// The ONE sshd Match block for the account.
pub fn render_dropin(user: &str, allowed_ips: &[String], password_auth: bool) -> String {
    let mut s = String::new();
    s.push_str(MARKER);
    s.push('\n');
    s.push_str("# Exactly one Match block for this account: sshd keeps the first value of each\n");
    s.push_str("# keyword, so a second block for the same user would merge silently.\n");
    s.push_str(&format!("Match User {user}\n"));
    if !allowed_ips.is_empty() {
        // Connections from any other address are refused before any
        // authentication method is tried (getpwnamallow -> allowed_user).
        let list: Vec<String> = allowed_ips.iter().map(|ip| format!("{user}@{ip}")).collect();
        s.push_str(&format!("\tAllowUsers {}\n", list.join(" ")));
    }
    s.push_str(&format!("\tPasswordAuthentication {}\n", if password_auth { "yes" } else { "no" }));
    s.push_str("\tKbdInteractiveAuthentication no\n");
    s.push_str("\tPubkeyAuthentication yes\n");
    s.push_str(&format!("\tAuthorizedKeysFile {KEYS_FILE}\n"));
    s.push_str(&format!("\tForceCommand {SHELL}\n"));
    for kw in [
        "AllowTcpForwarding no",
        "AllowStreamLocalForwarding no",
        "AllowAgentForwarding no",
        "X11Forwarding no",
        "PermitTTY no",
        "PermitTunnel no",
        "PermitUserRC no",
    ] {
        s.push('\t');
        s.push_str(kw);
        s.push('\n');
    }
    s
}

pub fn render_sudoers(user: &str) -> String {
    format!("{MARKER}\n{user} ALL=(root) NOPASSWD: {WRAPPER}\n")
}

pub fn render_shell() -> String {
    format!("#!/bin/sh\n{MARKER}\nexec sudo -n {WRAPPER} \"${{SSH_ORIGINAL_COMMAND:-}}\"\n")
}

/// The root wrapper. `conf`, `bwrap` and `owner_uid` are parameters only so
/// the tests can point it at a stub; production uses [`render_wrapper`].
pub fn render_wrapper_with(conf: &str, bwrap: &str, owner_uid: u32) -> String {
    WRAPPER_TEMPLATE
        .replace("@MARKER@", MARKER)
        .replace("@CONF@", conf)
        .replace("@BWRAP@", bwrap)
        .replace("@OWNER@", &owner_uid.to_string())
        .replace("@FORBIDDEN_TREES@", &FORBIDDEN_TREES.join(" "))
        .replace("@FORBIDDEN_EXACT@", &FORBIDDEN_EXACT.join(" "))
}

pub fn render_wrapper() -> String {
    render_wrapper_with(WRAPPER_CONF, BWRAP, 0)
}

/// The wrapper's config: journal tag, account, and one `bind=<name>:<path>`
/// per exposed folder (first = working directory).
pub fn render_wrapper_conf(tag: &str, user: &str, paths: &[PathSpec]) -> String {
    let mut s = format!("{MARKER}\ntag={tag}\nuser={user}\n");
    for p in paths {
        s.push_str(&format!("bind={}:{}\n", p.name, p.host_path));
    }
    s
}

/// `authorized_keys` content: every key `restrict`ed, plus `from=` when the
/// source addresses are restricted.
pub fn render_authorized_keys(keys: &[PublicKey], allowed_ips: &[String]) -> String {
    let mut s = format!("{MARKER}\n");
    let opts = if allowed_ips.is_empty() {
        "restrict".to_string()
    } else {
        format!("restrict,from=\"{}\"", allowed_ips.join(","))
    };
    for k in keys {
        if k.comment.is_empty() {
            s.push_str(&format!("{opts} {} {}\n", k.kind, k.blob_b64));
        } else {
            s.push_str(&format!("{opts} {} {} {}\n", k.kind, k.blob_b64, k.comment));
        }
    }
    s
}

const WRAPPER_TEMPLATE: &str = r#"#!/bin/sh
@MARKER@
# Root wrapper for the recovery account (run through sudo by the forced-command
# shell). The bind list and the journal tag are read from @CONF@
# (root-owned); nothing in this script comes from a request.
#
# SECURITY BOUNDARY. Active Backup for Business always sends `-s`
# (--protect-args): the real file list and most options travel INSIDE the rsync
# protocol, not in SSH_ORIGINAL_COMMAND, so the command filter below only sees
# the outer shape and is best effort (it is also why rrsync refuses ABB). What
# actually contains a session is the bwrap sandbox: the exposed folders bound
# read-only, no network, separate pid/ipc/uts/cgroup namespaces, and every
# capability dropped except CAP_DAC_READ_SEARCH (read-only access to files of
# other owners inside the exposed folders - what a backup needs); bwrap also
# sets no_new_privs, so no exec inside can regain one. No user
# namespace on purpose: in one, that capability would not apply to files owned
# by uids outside the mapping.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
CMD="${1:-}"
CONF=@CONF@
TAG=dockpanel-recovery
log() { logger -t "$TAG" --id=$$ -- "$1"; }
fail() { echo "accès de récupération : $1" >&2; exit 1; }
refuse() { log "refusée ($1)"; fail "$2"; }
forbidden() {
  [ "$1" = / ] && return 0
  for f in @FORBIDDEN_TREES@; do
    case "$1" in "$f"|"$f"/*) return 0 ;; esac
    case "$f" in "$1"/*) return 0 ;; esac
  done
  for f in @FORBIDDEN_EXACT@; do
    [ "$1" = "$f" ] && return 0
    case "$f" in "$1"/*) return 0 ;; esac
  done
  case "$1" in /home/*/*) ;; /home/*) return 0 ;; esac
  case "/$1/" in */.ssh/*|*/.gnupg/*) return 0 ;; esac
  return 1
}
if [ ! -f "$CONF" ] || [ -L "$CONF" ]; then fail "configuration absente"; fi
if [ "$(stat -c %u "$CONF")" != "@OWNER@" ] || [ -n "$(find "$CONF" -perm /022)" ]; then
  fail "configuration non sûre"
fi
CHDIR=
set --
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in
    ''|'#'*) ;;
    tag=*)
      TAG=${line#tag=}
      case "$TAG" in ''|*[!a-z0-9_-]*) TAG=dockpanel-recovery; fail "configuration invalide" ;; esac ;;
    user=*) ;;
    bind=*)
      v=${line#bind=}
      name=${v%%:*}
      src=${v#*:}
      case "$name" in ''|*[!a-z0-9_-]*) fail "configuration invalide" ;; esac
      case "$src" in /*) ;; *) fail "configuration invalide" ;; esac
      case "$src" in *[!A-Za-z0-9._/@+-]*) fail "configuration invalide" ;; esac
      # Re-checked at every pull: a folder swapped for a symlink since the
      # panel validated it must not expose something else.
      real=$(realpath -e -- "$src" 2>/dev/null) || refuse "dossier absent : $src" "dossier exposé indisponible"
      [ "$real" = "$src" ] || refuse "dossier modifié : $src -> $real" "dossier exposé modifié"
      [ -d "$real" ] || refuse "pas un dossier : $src" "dossier exposé indisponible"
      if forbidden "$real"; then refuse "dossier interdit : $src" "dossier exposé interdit"; fi
      [ -n "$CHDIR" ] || CHDIR="/$name"
      set -- "$@" --ro-bind "$src" "/$name" ;;
    *) fail "configuration invalide" ;;
  esac
done < "$CONF"
[ -n "$CHDIR" ] || fail "aucun dossier exposé"
log "commande: $CMD"
case "$CMD" in
  "rsync --server --sender "*) ;;
  *) log "refusée"; echo "accès de récupération : seule la lecture rsync est autorisée" >&2; exit 1 ;;
esac
case "$CMD" in
  *[\;\|\&\`\$\<\>\(\)\\\"\']*) log "refusée (caractères)"; echo "accès de récupération : commande refusée" >&2; exit 1 ;;
esac
set -f
# Allowlist of the visible shape: rsync --server --sender, ONE short-flag word,
# then only "." and absolute paths.
i=0
for w in $CMD; do
  i=$((i+1))
  case $i in
    1|2|3) ;;
    4) case "$w" in -*) ;; *) refuse "option $w" "option refusée" ;; esac
       case "${w#-}" in ''|*[!A-Za-z.]*) refuse "option $w" "option refusée" ;; esac ;;
    *) case "$w" in .|/*) ;; *) refuse "argument $w" "argument refusé" ;; esac ;;
  esac
  case "$w" in
    --remove-source-files*|--delete*|--log-file*|--write-batch*|--only-write-batch*|--rsync-path*|--files-from*|--temp-dir*|-T)
      refuse "option $w" "option refusée" ;;
  esac
done
[ "$i" -ge 4 ] || refuse "options manquantes" "commande refusée"
log "lecture autorisée: $CMD"
exec @BWRAP@ \
  --ro-bind /usr /usr \
  --symlink usr/bin /bin --symlink usr/sbin /sbin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  "$@" \
  --proc /proc --dev /dev --tmpfs /tmp \
  --unshare-pid --unshare-ipc --unshare-uts --unshare-net --unshare-cgroup \
  --cap-drop ALL --cap-add CAP_DAC_READ_SEARCH \
  --die-with-parent --new-session --clearenv --setenv PATH /usr/bin --chdir "$CHDIR" \
  -- $CMD
"#;

// ── Legacy parsing (pure) ──────────────────────────────────────────────

/// The account a legacy `Match User <u>` drop-in names.
pub fn parse_legacy_dropin_user(text: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let mut w = l.split_whitespace();
        match (w.next(), w.next(), w.next()) {
            (Some(m), Some(u), Some(name)) if m.eq_ignore_ascii_case("match") && u.eq_ignore_ascii_case("user") => {
                Some(name.to_string())
            }
            _ => None,
        }
    })
}

/// The binds of the legacy wrapper (`--ro-bind <src> /<name>`, `/usr`
/// excluded), the `--chdir` target first.
pub fn parse_legacy_wrapper(text: &str) -> Result<Vec<PathSpec>, String> {
    let words: Vec<&str> = text
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .flat_map(|l| l.split_whitespace())
        .filter(|w| *w != "\\")
        .collect();
    // Only the bwrap invocation is read, and every flag in it must be one the
    // hand-made wrapper is known to use: anything else (a read-write --bind,
    // --dev-bind, --cap-add, …) means the setup is not what we would adopt.
    let Some(start) = words.iter().position(|w| *w == "/usr/bin/bwrap" || *w == "bwrap") else {
        return Err("Aucun appel à bwrap trouvé dans le script manuel.".into());
    };
    let mut binds: Vec<PathSpec> = Vec::new();
    let mut chdir: Option<String> = None;
    let mut i = start + 1;
    while i < words.len() {
        let w = words[i];
        let arity = match w {
            "--" => break,
            "--ro-bind" | "--symlink" | "--setenv" => 2,
            "--proc" | "--dev" | "--tmpfs" | "--chdir" => 1,
            "--unshare-pid" | "--unshare-ipc" | "--unshare-uts" | "--unshare-net" | "--unshare-cgroup"
            | "--unshare-all" | "--die-with-parent" | "--new-session" | "--clearenv" => 0,
            other => {
                return Err(format!(
                    "Option bwrap inattendue dans le script manuel : « {} » (seuls des montages en lecture seule sont adoptés).",
                    printable(other)
                ));
            }
        };
        if i + arity >= words.len() {
            return Err("Appel à bwrap incomplet dans le script manuel.".into());
        }
        if w == "--ro-bind" {
            let (src, dst) = (words[i + 1], words[i + 2]);
            if dst != "/usr" {
                let name = dst.strip_prefix('/').unwrap_or("");
                if !valid_path_name(name) {
                    return Err(format!("Montage inattendu dans le script manuel : {} -> {}", printable(src), printable(dst)));
                }
                binds.push(PathSpec { name: name.to_string(), host_path: src.to_string() });
            }
        }
        if w == "--chdir" {
            chdir = Some(words[i + 1].trim_start_matches('/').to_string());
        }
        i += 1 + arity;
    }
    if binds.is_empty() {
        return Err("Aucun dossier exposé trouvé dans le script manuel.".into());
    }
    if let Some(c) = chdir {
        if let Some(pos) = binds.iter().position(|b| b.name == c) {
            let first = binds.remove(pos);
            binds.insert(0, first);
        }
    }
    Ok(binds)
}

/// The journal tag the legacy wrapper logs under (`logger -t <tag>`).
pub fn parse_legacy_tag(text: &str) -> Option<String> {
    let words: Vec<&str> = text.split_whitespace().collect();
    words
        .windows(3)
        .find(|w| w[0] == "logger" && w[1] == "-t")
        .map(|w| w[2].trim_matches('"').to_string())
        .filter(|t| valid_path_name(t))
}

/// Parse the panel's own wrapper config back: (tag, user, paths).
pub fn parse_wrapper_conf(text: &str) -> (Option<String>, Option<String>, Vec<PathSpec>) {
    let (mut tag, mut user, mut paths) = (None, None, Vec::new());
    for l in text.lines() {
        if let Some(t) = l.strip_prefix("tag=") {
            tag = Some(t.to_string());
        } else if let Some(u) = l.strip_prefix("user=") {
            user = Some(u.to_string());
        } else if let Some(b) = l.strip_prefix("bind=") {
            if let Some((n, p)) = b.split_once(':') {
                paths.push(PathSpec { name: n.to_string(), host_path: p.to_string() });
            }
        }
    }
    (tag, user, paths)
}

// ── Status parsing (pure) ──────────────────────────────────────────────

/// `passwd -S <u>` -> "set" | "locked" | "none".
pub fn parse_passwd_status(out: &str) -> &'static str {
    match out.split_whitespace().nth(1) {
        Some("P") | Some("PS") => "set",
        Some("L") | Some("LK") => "locked",
        _ => "none",
    }
}

/// The key lines of an authorized_keys file (options stripped).
pub fn parse_authorized_keys(text: &str) -> Vec<(String, String)> {
    use base64::Engine;
    let types = ["ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"];
    let mut out = Vec::new();
    for l in text.lines() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = l.split_whitespace().collect();
        let Some(i) = words.iter().position(|w| types.contains(w)) else { continue };
        let Some(b64) = words.get(i + 1) else { continue };
        let Ok(blob) = base64::engine::general_purpose::STANDARD.decode(b64) else { continue };
        let comment = words.get(i + 2..).map(|c| c.join(" ")).unwrap_or_default();
        out.push((fingerprint(&blob), comment));
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JournalEvent {
    pub at: String,
    pub message: String,
    #[serde(skip)]
    pub micros: i64,
    #[serde(skip)]
    pub pid: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LastPull {
    pub at: String,
    pub command: String,
}

fn rfc3339_from_micros(us: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp_micros(us)
        .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_default()
}

/// Parse `journalctl -o json` lines (any order) into events, oldest first.
pub fn parse_journal(json_lines: &str) -> Vec<JournalEvent> {
    let mut ev: Vec<JournalEvent> = json_lines
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|v| {
            let message = v.get("MESSAGE")?.as_str()?.to_string();
            let micros: i64 = v.get("__REALTIME_TIMESTAMP")?.as_str()?.parse().ok()?;
            let pid = v.get("SYSLOG_PID").and_then(|p| p.as_str()).map(str::to_string);
            Some(JournalEvent { at: rfc3339_from_micros(micros), message, micros, pid })
        })
        .collect();
    ev.sort_by_key(|e| e.micros);
    ev
}

/// Prefix of the line the panel's wrapper logs once a command passed the filter.
pub const ACCEPTED_PREFIX: &str = "lecture autorisée: ";

/// The newest ACCEPTED pull. The panel's wrapper marks one explicitly
/// ([`ACCEPTED_PREFIX`]). The hand-made wrapper did not: for its lines, a
/// `commande: rsync --server --sender …` counts unless the next line within 5
/// seconds (up to the next `commande:`) is a `refusée…`. A `commande:` line
/// carrying a SYSLOG_PID comes from the panel's wrapper and is never counted
/// by itself - only its explicit acceptance line is.
pub fn last_pull(events_oldest_first: &[JournalEvent]) -> Option<LastPull> {
    let mut found: Option<LastPull> = None;
    for (i, e) in events_oldest_first.iter().enumerate() {
        if let Some(cmd) = e.message.strip_prefix(ACCEPTED_PREFIX) {
            found = Some(LastPull { at: e.at.clone(), command: cmd.to_string() });
            continue;
        }
        let Some(cmd) = e.message.strip_prefix("commande: ") else { continue };
        if e.pid.is_some() || !cmd.starts_with("rsync --server --sender ") {
            continue;
        }
        let refused = events_oldest_first[i + 1..]
            .iter()
            .take_while(|n| n.micros - e.micros <= 5_000_000)
            .take_while(|n| !n.message.starts_with("commande: "))
            .any(|n| n.message.starts_with("refusée"));
        if !refused {
            found = Some(LastPull { at: e.at.clone(), command: cmd.to_string() });
        }
    }
    found
}

// ── The root install script ────────────────────────────────────────────

/// Fixed root script, run through `safe_command_unsandboxed`. Its arguments are
/// a stage directory the agent created and fixed tokens, never request
/// values. No `%` anywhere: it travels as a systemd-run argument.
///
/// `$1` stage dir, `$2` mode (apply | disable | restore), `$3` remove the
/// legacy files (0 | 1), `$4` account name (checked by the agent) for the
/// `sshd -T` read-back, `$5` the PasswordAuthentication value written (yes | no).
pub const APPLY_SCRIPT: &str = r#"set -u
STAGE=$1; MODE=$2; LEGACY=$3; RUSER=$4; PWAUTH=${5:-no}
BK="$STAGE/backup"
targets() {
  echo "dropin @DROPIN@"
  echo "sudoers @SUDOERS@"
  echo "shell @SHELL@"
  echo "wrapper @WRAPPER@"
  echo "conf @CONF@"
  echo "keys @KEYS@"
  echo "ldropin @LDROPIN@"
  echo "lsudoers @LSUDOERS@"
  echo "lshell @LSHELL@"
  echo "lwrapper @LWRAPPER@"
}
backup() {
  mkdir -p "$BK" && : > "$BK/present" || return 1
  targets | while read -r id path; do
    if [ -e "$path" ] || [ -L "$path" ]; then
      cp -a "$path" "$BK/$id" && echo "$id" >> "$BK/present" || exit 1
    fi
  done
}
restore() {
  targets | while read -r id path; do
    if grep -qx "$id" "$BK/present" 2>/dev/null; then
      mkdir -p "$(dirname "$path")"
      cp -a "$BK/$id" "$path.dprestore" && mv -f "$path.dprestore" "$path"
    else
      rm -f "$path"
    fi
  done
}
put() {
  install -o root -g root -m "$3" "$STAGE/$1" "$2.dpnew" && mv -f "$2.dpnew" "$2"
}
if [ "$MODE" = restore ]; then
  restore
  exit 0
fi
if [ "$MODE" = apply ]; then
  chmod 0440 "$STAGE/sudoers"
  if ! out=$(visudo -cf "$STAGE/sudoers" 2>&1); then
    echo "visudo a refusé le fichier sudoers : $out" >&2
    exit 10
  fi
fi
backup || { echo "sauvegarde des fichiers en place impossible" >&2; exit 20; }
if [ "$MODE" = apply ]; then
  if ! { install -d -o root -g root -m 0755 @KEYSDIR@ \
      && install -d -o root -g root -m 0755 @CONFDIR@ \
      && put conf @CONF@ 0644 \
      && put keys @KEYS@ 0644 \
      && put wrapper @WRAPPER@ 0755 \
      && put shell @SHELL@ 0755 \
      && put sudoers @SUDOERS@ 0440 \
      && put dropin @DROPIN@ 0644; }; then
    restore
    echo "installation des fichiers impossible" >&2
    exit 21
  fi
  if [ "$LEGACY" = 1 ]; then
    rm -f @LDROPIN@ @LSUDOERS@ @LSHELL@ @LWRAPPER@
  fi
else
  rm -f @DROPIN@ @SUDOERS@ @SHELL@ @WRAPPER@ @CONF@ @KEYS@ @LDROPIN@ @LSUDOERS@ @LSHELL@ @LWRAPPER@
  if [ -f "$STAGE/dropin" ]; then
    put dropin @DROPIN@ 0644 || { restore; echo "installation du bloc de refus impossible" >&2; exit 21; }
  fi
fi
if ! out=$(sshd -t 2>&1); then
  restore
  echo "sshd -t a refusé la configuration : $out" >&2
  exit 11
fi
eff=$(sshd -T -C "user=$RUSER,host=localhost,addr=127.0.0.1" 2>/dev/null)
bad=
want() {
  v=$(echo "$eff" | awk -v k="$1" '$1 == k { $1 = ""; sub(/^ /, ""); print; exit }')
  [ "$v" = "$2" ] && return 0
  bad="$1 = ${v:-absent}, attendu $2"
  return 1
}
if [ "$MODE" = apply ]; then
  want forcecommand @SHELL@ && want authorizedkeysfile @KEYS@ \
    && want passwordauthentication "$PWAUTH" && want kbdinteractiveauthentication no \
    && want allowtcpforwarding no && want allowstreamlocalforwarding no \
    && want allowagentforwarding no && want x11forwarding no \
    && want permittty no && want permittunnel no
elif [ -f "$STAGE/dropin" ]; then
  want denyusers "$RUSER" && want forcecommand /bin/false && want authorizedkeysfile none \
    && want passwordauthentication no && want pubkeyauthentication no
fi
if [ -n "$bad" ]; then
  restore
  echo "la configuration effective de sshd pour $RUSER ne correspond pas à celle du panel ($bad) : un autre bloc Match ou réglage prend le pas" >&2
  exit 12
fi
exit 0
"#;

pub fn render_apply_script() -> String {
    APPLY_SCRIPT
        .replace("@DROPIN@", DROPIN)
        .replace("@SUDOERS@", SUDOERS)
        .replace("@SHELL@", SHELL)
        .replace("@WRAPPER@", WRAPPER)
        .replace("@CONFDIR@", CONF_DIR)
        .replace("@CONF@", WRAPPER_CONF)
        .replace("@KEYSDIR@", KEYS_DIR)
        .replace("@KEYS@", KEYS_FILE)
        .replace("@LDROPIN@", LEGACY_DROPIN)
        .replace("@LSUDOERS@", LEGACY_SUDOERS)
        .replace("@LSHELL@", LEGACY_SHELL)
        .replace("@LWRAPPER@", LEGACY_WRAPPER)
}

// ── System side ────────────────────────────────────────────────────────

/// One apply/disable/password change at a time.
static LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> = std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

#[derive(Debug, Clone)]
pub struct PasswdEntry {
    pub uid: u32,
    pub home: String,
    pub shell: String,
}

async fn getent_passwd(name: &str) -> Option<PasswdEntry> {
    let out = safe_command("getent").args(["passwd", name]).output().await.ok()?;
    if !out.status.success() {
        return None;
    }
    let line = String::from_utf8_lossy(&out.stdout);
    let f: Vec<&str> = line.trim().split(':').collect();
    Some(PasswdEntry { uid: f.get(2)?.parse().ok()?, home: f.get(5)?.to_string(), shell: f.get(6).unwrap_or(&"").to_string() })
}

/// A caller-supplied account name is only ever used when it is the account
/// this panel manages or the hand-made one - never to run `passwd -S` or
/// `usermod -L` on an arbitrary account.
pub fn trusted_user(hint: Option<&str>, managed: Option<&str>, legacy: Option<&str>) -> Option<String> {
    let h = hint?;
    (validate_username(h).is_ok() && (Some(h) == managed || Some(h) == legacy)).then(|| h.to_string())
}

/// Does an account of that name exist? (Read-only; lets the backend refuse a
/// rename onto someone's real account before saving anything.)
pub async fn account_exists(name: &str) -> bool {
    validate_username(name).is_ok() && getent_passwd(name).await.is_some()
}

fn read(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

fn exists(path: &str) -> bool {
    std::path::Path::new(path).symlink_metadata().is_ok()
}

pub fn managed_user() -> Option<String> {
    read(MANAGED_USER_FILE).map(|s| s.trim().to_string()).filter(|s| validate_username(s).is_ok())
}

#[derive(Debug, Clone, Serialize)]
pub struct Legacy {
    pub username: Option<String>,
    pub paths: Vec<PathSpec>,
    pub tag: Option<String>,
    pub parse_error: Option<String>,
}

pub fn legacy_state() -> Option<Legacy> {
    if !LEGACY_FILES.iter().any(|p| exists(p)) {
        return None;
    }
    let username = read(LEGACY_DROPIN).and_then(|t| parse_legacy_dropin_user(&t));
    let wrapper = read(LEGACY_WRAPPER);
    let (paths, parse_error) = match wrapper.as_deref().map(parse_legacy_wrapper) {
        Some(Ok(p)) => (p, None),
        Some(Err(e)) => (Vec::new(), Some(e)),
        None => (Vec::new(), Some(format!("{LEGACY_WRAPPER} est absent."))),
    };
    let tag = wrapper.as_deref().and_then(parse_legacy_tag);
    Some(Legacy { username, paths, tag, parse_error })
}

pub async fn password_status(user: &str) -> &'static str {
    if validate_username(user).is_err() {
        return "none";
    }
    match safe_command("passwd").args(["-S", user]).output().await {
        Ok(o) if o.status.success() => parse_passwd_status(&String::from_utf8_lossy(&o.stdout)),
        _ => "none",
    }
}

/// Journal lines of `tag` written by root (`_UID=0`): the wrapper runs as root
/// through sudo, so a local user's `logger -t <tag>` can neither fake a pull
/// nor push one out of view.
async fn journal(tag: &str, extra: &[&str]) -> Vec<JournalEvent> {
    if !valid_path_name(tag) {
        return Vec::new();
    }
    let mut cmd = safe_command("journalctl");
    cmd.args(["-t", tag, "_UID=0", "-o", "json", "--no-pager", "-q"]).args(extra).kill_on_drop(true);
    let out = cmd.output();
    match tokio::time::timeout(std::time::Duration::from_secs(20), out).await {
        Ok(Ok(o)) => parse_journal(&String::from_utf8_lossy(&o.stdout)),
        _ => Vec::new(),
    }
}

/// The recent lines plus, searched separately so that any amount of refused
/// noise cannot hide it, the newest explicit acceptance line.
async fn journal_events(tag: &str) -> Vec<JournalEvent> {
    let mut events = journal(tag, &["-n", "2000"]).await;
    let pattern = format!("^{ACCEPTED_PREFIX}");
    for e in journal(tag, &["-r", "-n", "1", "-g", &pattern]).await {
        if !events.iter().any(|x| x.micros == e.micros && x.message == e.message) {
            events.push(e);
        }
    }
    events.sort_by_key(|e| e.micros);
    events
}

/// GET /recovery-access/status
pub async fn status(username_hint: Option<&str>) -> serde_json::Value {
    let managed = exists(DROPIN) && exists(WRAPPER_CONF);
    let conf = read(WRAPPER_CONF).map(|t| parse_wrapper_conf(&t));
    let legacy = legacy_state();
    let managed_user = managed_user();
    let legacy_user = legacy.as_ref().and_then(|l| l.username.clone());
    let username = trusted_user(username_hint, managed_user.as_deref(), legacy_user.as_deref())
        .or_else(|| conf.as_ref().and_then(|c| c.1.clone()).filter(|u| validate_username(u).is_ok()))
        .or_else(|| managed_user.clone())
        .or_else(|| legacy_user.clone());
    let tag = conf
        .as_ref()
        .and_then(|c| c.0.clone())
        .or_else(|| legacy.as_ref().and_then(|l| l.tag.clone()))
        .or_else(|| username.clone());
    let pw = match &username {
        Some(u) => password_status(u).await,
        None => "none",
    };
    let account_exists = match &username {
        Some(u) => getent_passwd(u).await.is_some(),
        None => false,
    };
    let keys: Vec<serde_json::Value> = if managed {
        read(KEYS_FILE)
            .map(|t| parse_authorized_keys(&t))
            .unwrap_or_default()
            .into_iter()
            .map(|(fp, c)| serde_json::json!({ "fingerprint": fp, "comment": c }))
            .collect()
    } else {
        Vec::new()
    };
    let events = match &tag {
        Some(t) => journal_events(t).await,
        None => Vec::new(),
    };
    let last = last_pull(&events);
    let recent: Vec<&JournalEvent> = events.iter().rev().take(20).collect();
    serde_json::json!({
        "managed": managed,
        "managed_user": managed_user,
        "username": username,
        "account_exists": account_exists,
        "paths": conf.map(|c| c.2).unwrap_or_default(),
        "legacy_detected": legacy.is_some(),
        "legacy": legacy,
        "password_status": pw,
        "ssh_keys": keys,
        "journal_tag": tag,
        "last_pull": last,
        "recent_events": recent,
    })
}

/// Root helper of [`resolve_paths`]: one line per argument, `DIR <canonical>`,
/// `NOTDIR` or `MISSING`.
pub const RESOLVE_SCRIPT: &str = r#"for p; do
  if r=$(realpath -e -- "$p" 2>/dev/null); then
    if [ -d "$r" ]; then echo "DIR $r"; else echo "NOTDIR"; fi
  else
    echo "MISSING"
  fi
done"#;

/// Resolve each host path on the REAL filesystem (`/home` is hidden from the
/// agent by ProtectHome), require an existing directory, and re-check the
/// canonical path against the forbidden roots and the alphabet.
async fn resolve_paths(paths: &[PathSpec]) -> Result<Vec<PathSpec>, RaError> {
    // Run from a staged file, not as a multi-line systemd-run argument.
    let stage = new_stage()?;
    write_stage(&stage, "resolve.sh", RESOLVE_SCRIPT)?;
    let mut cmd = safe_command_unsandboxed("sh", &[]);
    cmd.arg(stage.join("resolve.sh"));
    for p in paths {
        cmd.arg(&p.host_path);
    }
    let out = cmd.output_with_timeout(std::time::Duration::from_secs(30)).await;
    let _ = std::fs::remove_dir_all(&stage);
    let out = out.map_err(RaError::Failed)?;
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() != paths.len() {
        return Err(RaError::Failed("Résolution des chemins impossible.".into()));
    }
    let mut resolved = Vec::new();
    for (p, l) in paths.iter().zip(lines) {
        let canon = match l.strip_prefix("DIR ") {
            Some(c) => c.to_string(),
            None if l == "NOTDIR" => {
                return Err(RaError::Invalid(format!("« {} » n'est pas un dossier.", p.host_path)));
            }
            None => return Err(RaError::Invalid(format!("Le dossier « {} » n'existe pas.", p.host_path))),
        };
        if !canon.starts_with('/') || !valid_path_chars(&canon) {
            return Err(RaError::Invalid(format!(
                "« {} » mène à « {} », qui contient des caractères non autorisés.",
                p.host_path,
                printable(&canon)
            )));
        }
        if host_path_forbidden(&canon) {
            return Err(RaError::Invalid(format!(
                "« {} » mène à « {canon} », qui ne peut pas être exposé (dossier système ou du panel).",
                p.host_path
            )));
        }
        resolved.push(PathSpec { name: p.name.clone(), host_path: canon });
    }
    Ok(resolved)
}

async fn run_root(what: &str, program: &str, args: &[&str]) -> Result<(), String> {
    let out = safe_command_unsandboxed(program, &[])
        .args(args)
        .output_with_timeout(std::time::Duration::from_secs(60))
        .await?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("{what} : {}", String::from_utf8_lossy(&out.stderr).trim()))
    }
}

async fn reload_sshd() -> Result<(), String> {
    let unit = crate::services::security::ssh_service_unit();
    let out = safe_command("systemctl")
        .args(["try-reload-or-restart", unit])
        .output()
        .await
        .map_err(|e| format!("systemctl n'a pas pu être lancé : {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("rechargement de sshd impossible : {}", String::from_utf8_lossy(&out.stderr).trim()))
    }
}

/// A fresh stage directory under `/var/lib/dockpanel`, root-only.
fn new_stage() -> Result<std::path::PathBuf, RaError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(STAGE_ROOT).map_err(|e| RaError::Failed(format!("{STAGE_ROOT} : {e}")))?;
    let _ = std::fs::set_permissions(STAGE_ROOT, std::fs::Permissions::from_mode(0o700));
    let dir = std::path::Path::new(STAGE_ROOT).join(format!("stage-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir(&dir).map_err(|e| RaError::Failed(format!("{} : {e}", dir.display())))?;
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    Ok(dir)
}

/// Run the root script; on success reload sshd, and if THAT fails, restore
/// the backed-up files and reload again.
async fn run_transaction(stage: &std::path::Path, mode: &str, legacy: bool, user: &str, pwauth: &str) -> Result<(), RaError> {
    // Run by path, exactly as the Docker integration test runs it: a
    // multi-line script never travels as a systemd-run argument.
    write_stage(stage, "apply.sh", &render_apply_script())?;
    let stage_s = stage.to_string_lossy().to_string();
    let script = format!("{stage_s}/apply.sh");
    let out = safe_command_unsandboxed("sh", &[])
        .args([script.as_str(), stage_s.as_str(), mode, if legacy { "1" } else { "0" }, user, pwauth])
        .output_with_timeout(std::time::Duration::from_secs(90))
        .await
        .map_err(RaError::Failed)?;
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let msg = if msg.is_empty() { "échec de l'installation".to_string() } else { msg };
        return Err(match out.status.code() {
            Some(10) | Some(11) | Some(12) => RaError::Rejected(format!(
                "Configuration refusée, les fichiers précédents ont été restaurés : {msg}"
            )),
            Some(20) | Some(21) => RaError::Rejected(format!(
                "Installation impossible, les fichiers précédents ont été restaurés : {msg}"
            )),
            _ => RaError::Failed(format!("Échec de l'installation : {msg}")),
        });
    }
    if let Err(e) = reload_sshd().await {
        let _ = safe_command_unsandboxed("sh", &[])
            .args([script.as_str(), stage_s.as_str(), "restore", "0", user])
            .output_with_timeout(std::time::Duration::from_secs(60))
            .await;
        let _ = reload_sshd().await;
        return Err(RaError::Rejected(format!("{e} ; les fichiers précédents ont été restaurés.")));
    }
    Ok(())
}

fn write_stage(stage: &std::path::Path, name: &str, content: &str) -> Result<(), RaError> {
    std::fs::write(stage.join(name), content).map_err(|e| RaError::Failed(format!("préparation de {name} : {e}")))
}

fn record_managed_user(user: &str) {
    if std::fs::create_dir_all(CONF_DIR).is_ok() {
        let tmp = format!("{MANAGED_USER_FILE}.tmp");
        if std::fs::write(&tmp, format!("{user}\n")).and_then(|_| std::fs::rename(&tmp, MANAGED_USER_FILE)).is_err() {
            tracing::warn!("recovery access: could not record the managed account in {MANAGED_USER_FILE}");
        }
    }
}

async fn lock_password(user: &str) -> Result<(), String> {
    validate_username(user)?;
    run_root("verrouillage du mot de passe", "usermod", &["-L", user]).await
}

/// Shells that refuse every login: the account gets one while disabled.
const NOLOGIN_SHELLS: &[&str] = &["/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false"];
const NOLOGIN: &str = "/usr/sbin/nologin";
/// The shell the account had before a disable, restored on the next enable
/// (sshd runs ForceCommand through the account's shell, so it must be real).
pub const SAVED_SHELL_FILE: &str = "/etc/dockpanel/recovery-access/shell.saved";

/// The shell to give back on enable: the saved one when it is a real shell,
/// else /bin/sh.
pub fn shell_to_restore(saved: Option<&str>) -> &str {
    match saved.map(str::trim) {
        Some(s) if s.starts_with('/') && !NOLOGIN_SHELLS.contains(&s) && !s.contains(char::is_whitespace) && !s.is_empty() => s,
        _ => "/bin/sh",
    }
}

/// The deny-only block left in place while the access is disabled: with the
/// wrapper gone, nothing else stops a key the account may have in
/// `~/.ssh/authorized_keys` from opening a session or a tunnel.
pub fn render_disabled_dropin(user: &str) -> String {
    let mut s = format!("{MARKER}\n# Recovery access DISABLED: this account may not log in at all.\nMatch User {user}\n");
    for kw in [
        format!("DenyUsers {user}"),
        "PasswordAuthentication no".into(),
        "PubkeyAuthentication no".into(),
        "KbdInteractiveAuthentication no".into(),
        "AuthorizedKeysFile none".into(),
        "ForceCommand /bin/false".into(),
        "AllowTcpForwarding no".into(),
        "AllowStreamLocalForwarding no".into(),
        "AllowAgentForwarding no".into(),
        "X11Forwarding no".into(),
        "PermitTTY no".into(),
        "PermitTunnel no".into(),
    ] {
        s.push('\t');
        s.push_str(&kw);
        s.push('\n');
    }
    s
}

/// Keys of the hand-made account (`~/.ssh/authorized_keys`, read as root:
/// /home is hidden from the agent). Valid ones are imported (their options
/// dropped: the panel sets `restrict`/`from=`), invalid ones skipped with a note.
pub fn import_legacy_keys(text: &str) -> (Vec<String>, Vec<String>) {
    let types = ["ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"];
    let (mut keys, mut notes) = (Vec::new(), Vec::new());
    for (n, l) in text.lines().enumerate() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = l.split_whitespace().collect();
        let line = match words.iter().position(|w| types.contains(w)) {
            Some(i) => words[i..].join(" "),
            None => l.to_string(),
        };
        match parse_public_key(&line) {
            Ok(k) => keys.push(if k.comment.is_empty() {
                format!("{} {}", k.kind, k.blob_b64)
            } else {
                format!("{} {} {}", k.kind, k.blob_b64, k.comment)
            }),
            Err(e) => notes.push(format!("Ligne {} de authorized_keys ignorée : {e}", n + 1)),
        }
    }
    (keys, notes)
}

async fn read_as_root(path: &str) -> Option<String> {
    let out = safe_command_unsandboxed("cat", &[])
        .args(["--", path])
        .output_with_timeout(std::time::Duration::from_secs(20))
        .await
        .ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).to_string())
}

/// Apply (or adopt, when `adopt` is true) a configuration.
pub async fn apply(req: ApplyRequest, adopt: bool) -> Result<serde_json::Value, RaError> {
    let _guard = LOCK.lock().await;
    let legacy = legacy_state();
    let managed = managed_user();

    // What is being configured.
    let (username, paths) = if adopt {
        let Some(l) = legacy.as_ref() else {
            return Err(RaError::Conflict("Aucune configuration manuelle à adopter sur ce serveur.".into()));
        };
        if let Some(e) = &l.parse_error {
            return Err(RaError::Conflict(format!("La configuration manuelle n'est pas adoptable : {e}")));
        }
        let Some(u) = l.username.clone() else {
            return Err(RaError::Conflict(format!("Aucun « Match User » trouvé dans {LEGACY_DROPIN}.")));
        };
        (u, l.paths.clone())
    } else {
        if legacy.is_some() {
            return Err(RaError::Conflict(
                "Une configuration manuelle (nas-pull) est présente sur ce serveur : adoptez-la d'abord.".into(),
            ));
        }
        (req.username.trim().to_string(), req.paths.clone())
    };

    validate_username(&username).map_err(RaError::Invalid)?;
    validate_paths_lexical(&paths).map_err(RaError::Invalid)?;
    let ips = validate_ips(&req.allowed_ips).map_err(RaError::Invalid)?;
    let mut key_lines = req.ssh_public_keys.clone();

    // An existing account may only be the one this panel already manages, or
    // the hand-made one being adopted - never someone's real account.
    let legacy_user = legacy.as_ref().and_then(|l| l.username.clone());
    let existing = getent_passwd(&username).await;
    let ours = managed.as_deref() == Some(username.as_str()) || (adopt && legacy_user.as_deref() == Some(username.as_str()));
    if let Some(e) = &existing {
        if !ours {
            return Err(RaError::Invalid(format!(
                "Le compte « {username} » existe déjà sur le serveur et n'est pas géré par le panel."
            )));
        }
        if e.uid < 1000 || e.uid == 65534 {
            return Err(RaError::Invalid(format!("« {username} » est un compte système.")));
        }
    }

    // Adoption carries the hand-made account's keys over.
    let mut notes: Vec<String> = Vec::new();
    let mut imported: Vec<String> = Vec::new();
    if adopt {
        if let Some(e) = &existing {
            if e.home.starts_with('/') && valid_path_chars(&e.home) {
                if let Some(text) = read_as_root(&format!("{}/.ssh/authorized_keys", e.home.trim_end_matches('/'))).await {
                    let (k, n) = import_legacy_keys(&text);
                    imported = k;
                    notes = n;
                }
            }
        }
        key_lines.extend(imported.iter().cloned());
    }
    let keys = validate_keys(&key_lines).map_err(RaError::Invalid)?;

    let paths = resolve_paths(&paths).await?;

    // Journal tag: the hand-made one on adoption (its history continues), the
    // installed one on a re-apply of the same account, else the account name.
    let current_conf = read(WRAPPER_CONF).map(|t| parse_wrapper_conf(&t));
    let tag = if adopt {
        legacy.as_ref().and_then(|l| l.tag.clone()).unwrap_or_else(|| username.clone())
    } else {
        current_conf
            .as_ref()
            .filter(|c| c.1.as_deref() == Some(username.as_str()))
            .and_then(|c| c.0.clone())
            .filter(|t| valid_path_name(t))
            .unwrap_or_else(|| username.clone())
    };

    // Create the account if needed; undone if anything below fails.
    let mut created = false;
    let mut shell_changed_from: Option<String> = None;
    match &existing {
        None => {
            run_root(
                "création du compte",
                "useradd",
                &["--create-home", "--shell", "/bin/sh", "--user-group", "--comment", "CyberHunter recovery access", &username],
            )
            .await
            .map_err(RaError::Failed)?;
            created = true;
        }
        Some(e) if NOLOGIN_SHELLS.contains(&e.shell.as_str()) || e.shell.is_empty() => {
            // Disabled earlier: give back a real shell, ForceCommand needs one.
            let saved = read(SAVED_SHELL_FILE);
            let shell = shell_to_restore(saved.as_deref()).to_string();
            run_root("rétablissement du shell", "usermod", &["--shell", &shell, &username])
                .await
                .map_err(RaError::Failed)?;
            shell_changed_from = Some(if e.shell.is_empty() { NOLOGIN.to_string() } else { e.shell.clone() });
        }
        Some(_) => {}
    }

    let result = async {
        let password_set = password_status(&username).await == "set";
        let stage = new_stage()?;
        let staged = (|| {
            write_stage(&stage, "dropin", &render_dropin(&username, &ips, password_set))?;
            write_stage(&stage, "sudoers", &render_sudoers(&username))?;
            write_stage(&stage, "shell", &render_shell())?;
            write_stage(&stage, "wrapper", &render_wrapper())?;
            write_stage(&stage, "conf", &render_wrapper_conf(&tag, &username, &paths))?;
            write_stage(&stage, "keys", &render_authorized_keys(&keys, &ips))
        })();
        let done = match staged {
            Ok(()) => run_transaction(&stage, "apply", adopt, &username, if password_set { "yes" } else { "no" }).await,
            Err(e) => Err(e),
        };
        let _ = std::fs::remove_dir_all(&stage);
        done
    }
    .await;

    if let Err(e) = result {
        if created {
            if let Err(u) = run_root("suppression du compte créé", "userdel", &["--remove", &username]).await {
                tracing::warn!("recovery access: rollback of the new account {username} failed: {u}");
            }
        }
        if let Some(prev) = shell_changed_from {
            let _ = run_root("retour du shell", "usermod", &["--shell", &prev, &username]).await;
        }
        return Err(e);
    }

    // The previous managed account, if renamed, keeps no way in.
    if let Some(old) = managed.filter(|m| *m != username) {
        if let Err(e) = lock_password(&old).await {
            tracing::warn!("recovery access: could not lock the previous account {old}: {e}");
        }
        if let Err(e) = run_root("shell de l'ancien compte", "usermod", &["--shell", NOLOGIN, &old]).await {
            tracing::warn!("recovery access: could not set nologin on the previous account {old}: {e}");
        }
    }
    record_managed_user(&username);
    for n in &notes {
        tracing::warn!("recovery access adoption: {n}");
    }
    tracing::info!(
        "recovery access {}: user={username} tag={tag} paths={} ips={} keys={} (imported {})",
        if adopt { "adopted" } else { "applied" },
        paths.len(),
        ips.len(),
        keys.len(),
        imported.len()
    );
    let mut st = status(Some(&username)).await;
    if adopt {
        st["imported_keys"] = serde_json::json!(imported);
        st["adopt_notes"] = serde_json::json!(notes);
    }
    Ok(st)
}

/// Remove every file (managed and legacy) and leave a deny-only Match block,
/// reload sshd, lock the password and set a nologin shell (the previous one
/// is remembered for the next enable). The account and its home stay.
pub async fn disable(username_hint: Option<&str>) -> Result<serde_json::Value, RaError> {
    let _guard = LOCK.lock().await;
    let managed = managed_user();
    let legacy_user = legacy_state().and_then(|l| l.username);
    let user = trusted_user(username_hint, managed.as_deref(), legacy_user.as_deref())
        .or(managed)
        .or(legacy_user);
    let entry = match &user {
        Some(u) => getent_passwd(u).await.filter(|e| e.uid >= 1000 && e.uid != 65534),
        None => None,
    };
    let anything = exists(DROPIN) || exists(SUDOERS) || exists(WRAPPER) || exists(SHELL) || exists(KEYS_FILE)
        || LEGACY_FILES.iter().any(|p| exists(p));
    if anything || entry.is_some() {
        let stage = new_stage()?;
        let done = async {
            if let (Some(u), Some(_)) = (&user, &entry) {
                write_stage(&stage, "dropin", &render_disabled_dropin(u))?;
            }
            run_transaction(&stage, "disable", true, user.as_deref().unwrap_or("nobody"), "no").await
        }
        .await;
        let _ = std::fs::remove_dir_all(&stage);
        done?;
    }
    if let (Some(u), Some(e)) = (&user, &entry) {
        lock_password(u).await.map_err(RaError::Failed)?;
        if !NOLOGIN_SHELLS.contains(&e.shell.as_str()) {
            if std::fs::create_dir_all(CONF_DIR).is_ok() {
                let _ = std::fs::write(SAVED_SHELL_FILE, format!("{}\n", e.shell));
            }
            run_root("shell nologin", "usermod", &["--shell", NOLOGIN, u]).await.map_err(RaError::Failed)?;
        }
    }
    tracing::info!("recovery access disabled (user={})", user.as_deref().unwrap_or("-"));
    Ok(status(user.as_deref()).await)
}

/// The account a password change may touch: the managed one only.
async fn password_target(user: &str) -> Result<(), RaError> {
    validate_username(user).map_err(RaError::Invalid)?;
    if managed_user().as_deref() != Some(user) {
        return Err(RaError::Conflict(format!("Le compte « {user} » n'est pas géré par le panel.")));
    }
    match getent_passwd(user).await {
        Some(e) if e.uid >= 1000 && e.uid != 65534 => Ok(()),
        Some(_) => Err(RaError::Invalid(format!("« {user} » est un compte système."))),
        None => Err(RaError::Conflict(format!("Le compte « {user} » n'existe pas sur le serveur."))),
    }
}

pub fn validate_password(pw: &str) -> Result<(), String> {
    let n = pw.chars().count();
    if n < 12 {
        return Err("Le mot de passe doit contenir au moins 12 caractères.".into());
    }
    if n > 128 {
        return Err("Le mot de passe doit contenir au plus 128 caractères.".into());
    }
    if pw.chars().any(|c| c.is_control()) {
        return Err("Le mot de passe ne doit pas contenir de caractères de contrôle.".into());
    }
    Ok(())
}

/// SHA-512-crypt with a 12-byte (16-character) salt: see
/// `sftp_accounts::set_password` for why the crate default salt length
/// silently breaks every login.
/// SHA-512-crypt cost: 100 000 rounds (the crate default is 5 000).
pub const PASSWORD_ROUNDS: u32 = 100_000;

pub fn hash_password(plaintext: &str) -> Result<String, RaError> {
    use sha_crypt::{PasswordHasher, ShaCrypt};
    let salt: [u8; 12] = {
        use rand::Rng;
        rand::rng().random()
    };
    let params = sha_crypt::Params::new(PASSWORD_ROUNDS)
        .map_err(|_| RaError::Failed("Paramètres de chiffrement invalides.".into()))?;
    ShaCrypt::new(sha_crypt::Algorithm::Sha512Crypt, params)
        .hash_password_with_salt(plaintext.as_bytes(), &salt)
        .map(|h| h.as_str().to_string())
        .map_err(|_| RaError::Failed("Le mot de passe n'a pas pu être chiffré.".into()))
}

/// Set the account's password: hashed in-process (SHA-512-crypt), the
/// `<user>:<hash>` line fed to `chpasswd -e` on its stdin from a 0600 root-only
/// staging file that is removed whatever the outcome. The plaintext never
/// leaves this process; neither it nor the hash is logged or returned.
pub async fn set_password(user: &str, plaintext: &str) -> Result<(), RaError> {
    let _guard = LOCK.lock().await;
    password_target(user).await?;
    validate_password(plaintext).map_err(RaError::Invalid)?;
    let hash = hash_password(plaintext)?;
    let stage = new_stage()?;
    let path = stage.join("chpasswd.in");
    let write = || -> std::io::Result<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
        f.write_all(format!("{user}:{}\n", hash.as_str()).as_bytes())
    };
    if write().is_err() {
        let _ = std::fs::remove_dir_all(&stage);
        return Err(RaError::Failed("Le mot de passe n'a pas pu être préparé.".into()));
    }
    let path_s = path.to_string_lossy().to_string();
    let out = safe_command_unsandboxed("sh", &[])
        .args(["-c", "exec chpasswd -e < \"$1\"", "sh", &path_s])
        .output_with_timeout(std::time::Duration::from_secs(30))
        .await;
    let _ = std::fs::remove_dir_all(&stage);
    match out {
        Ok(o) if o.status.success() => {
            tracing::info!("recovery access: password set for {user}");
            Ok(())
        }
        Ok(o) => Err(RaError::Failed(format!(
            "chpasswd a échoué : {}",
            String::from_utf8_lossy(&o.stderr).trim()
        ))),
        Err(e) => Err(RaError::Failed(e)),
    }
}

pub async fn lock(user: &str) -> Result<(), RaError> {
    let _guard = LOCK.lock().await;
    password_target(user).await?;
    lock_password(user).await.map_err(RaError::Failed)?;
    tracing::info!("recovery access: password locked for {user}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEGACY_WRAPPER_TEXT: &str = include_str!("testdata/recovery_legacy/nas-pull-rrsync");
    const LEGACY_DROPIN_TEXT: &str = include_str!("testdata/recovery_legacy/98-nas-pull.conf");

    // ed25519 / rsa-3072 / ecdsa-256 test keys (public halves only).
    const ED: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl nas@backup";

    fn ps(name: &str, host: &str) -> PathSpec {
        PathSpec { name: name.into(), host_path: host.into() }
    }

    #[test]
    fn usernames() {
        assert!(validate_username("nas-pull").is_ok());
        assert!(validate_username("_svc").is_ok());
        assert!(validate_username("a").is_ok());
        assert!(validate_username(&"a".repeat(32)).is_ok());
        assert!(validate_username(&"a".repeat(33)).is_err());
        for bad in ["", "Nas", "1abc", "-x", "a.b", "a b", "a;b", "a\nb", "a$", "é"] {
            assert!(validate_username(bad).is_err(), "{bad:?} accepted");
        }
        for reserved in ["root", "www-data", "sshd", "dockpanel"] {
            assert!(validate_username(reserved).is_err());
        }
    }

    #[test]
    fn ips_and_networks() {
        assert_eq!(parse_ip_or_cidr("92.145.152.137").unwrap(), "92.145.152.137");
        assert_eq!(parse_ip_or_cidr(" 10.0.0.0/24 ").unwrap(), "10.0.0.0/24");
        assert_eq!(parse_ip_or_cidr("2001:db8::/32").unwrap(), "2001:db8::/32");
        assert_eq!(parse_ip_or_cidr("2001:DB8::1").unwrap(), "2001:db8::1");
        assert_eq!(parse_ip_or_cidr("0.0.0.0/0").unwrap(), "0.0.0.0/0");
        for bad in ["", "1.2.3", "1.2.3.4/33", "10.0.0.5/24", "1.2.3.4/", "1.2.3.4/-1", "host.example", "1.2.3.4 5.6.7.8", "1.2.3.4,5.6.7.8", "::/129", "1.2.3.4/0024"] {
            assert!(parse_ip_or_cidr(bad).is_err(), "{bad:?} accepted");
        }
        let v = validate_ips(&["1.2.3.4".into(), "1.2.3.4".into(), "10.0.0.0/8".into()]).unwrap();
        assert_eq!(v, vec!["1.2.3.4".to_string(), "10.0.0.0/8".to_string()]);
    }

    #[test]
    fn path_rules() {
        assert!(validate_paths_lexical(&[ps("data", "/var/backups/dockpanel"), ps("apps", "/home/bastien/apps")]).is_ok());
        assert!(validate_paths_lexical(&[]).is_err());
        for (n, h) in [
            ("data", "/"), ("data", "/etc"), ("data", "/etc/dockpanel"), ("data", "/root/x"), ("data", "/proc"),
            ("data", "/sys/kernel"), ("data", "/dev"), ("data", "/boot"), ("data", "/var/lib/dockpanel/git"),
            ("data", "/var"), ("data", "/var/lib"), ("data", "/opt"), ("data", "relative"), ("data", "/a b"),
            ("data", "/a;b"), ("data", "/a/../etc"), ("data", "/a:b"), ("data", "/a\nb"), ("Data", "/srv"),
            ("", "/srv"), ("usr", "/srv"), ("d.x", "/srv"),
        ] {
            assert!(validate_paths_lexical(&[ps(n, h)]).is_err(), "{n} {h:?} accepted");
        }
        assert!(validate_paths_lexical(&[ps("a", "/srv/a"), ps("a", "/srv/b")]).is_err());
        assert!(host_path_forbidden("/"));
        assert!(host_path_forbidden("/var"));
        assert!(!host_path_forbidden("/var/backups/dockpanel"));
        assert!(!host_path_forbidden("/home/bastien/projects"));
        assert!(!host_path_forbidden("/etcetera"));
        for p in ["/var/backups", "/var/lib/docker/volumes/x", "/var/lib/mysql", "/var/lib/postgresql/16", "/var/log", "/var/spool/cron", "/usr/local", "/usr", "/home", "/home/bastien", "/home/bastien/.ssh", "/home/b/x/.gnupg/y", "/bin", "/lib64", "/snap/core", "/srv", "/opt"] {
            assert!(host_path_forbidden(p), "{p} allowed");
        }
        for p in ["/var/backups/dockpanel", "/home/bastien/projects", "/home/bastien/apps", "/srv/backups", "/opt/data", "/var/lib/app-data"] {
            assert!(!host_path_forbidden(p), "{p} refused");
        }
    }

    #[test]
    fn keys_parse_and_fingerprint() {
        let k = parse_public_key(ED).unwrap();
        assert_eq!(k.kind, "ssh-ed25519");
        assert_eq!(k.comment, "nas@backup");
        assert!(k.fingerprint.starts_with("SHA256:"));
        assert_eq!(k.fingerprint.len(), "SHA256:".len() + 43);
        // A type that does not match the blob.
        assert!(parse_public_key(&ED.replace("ssh-ed25519 ", "ssh-rsa ")).is_err());
        // Options are not accepted from the caller.
        assert!(parse_public_key(&format!("command=\"/bin/sh\" {ED}")).is_err());
        assert!(parse_public_key("ssh-dss AAAAB3NzaC1kc3M= x").is_err());
        assert!(parse_public_key("ssh-ed25519 !!!notbase64").is_err());
        assert!(parse_public_key(&format!("{ED}\nssh-ed25519 AAAA")).is_err());
        // Short RSA (1024-bit) refused: build a blob by hand.
        use base64::Engine;
        let mut blob = Vec::new();
        for part in [b"ssh-rsa".to_vec(), vec![1, 0, 1], { let mut n = vec![0u8]; n.extend(vec![0xffu8; 128]); n }] {
            blob.extend((part.len() as u32).to_be_bytes());
            blob.extend(part);
        }
        let short = format!("ssh-rsa {}", base64::engine::general_purpose::STANDARD.encode(&blob));
        assert!(parse_public_key(&short).unwrap_err().contains("2048"));
        let mut blob = Vec::new();
        for part in [b"ssh-rsa".to_vec(), vec![1, 0, 1], { let mut n = vec![0u8]; n.extend(vec![0xffu8; 256]); n }] {
            blob.extend((part.len() as u32).to_be_bytes());
            blob.extend(part);
        }
        let ok = format!("ssh-rsa {} k", base64::engine::general_purpose::STANDARD.encode(&blob));
        assert!(parse_public_key(&ok).is_ok());
        // Dedup by fingerprint.
        assert_eq!(validate_keys(&[ED.into(), ED.into()]).unwrap().len(), 1);
    }

    #[test]
    fn dropin_one_block_with_ip_restriction() {
        let d = render_dropin("nas-pull", &["92.145.152.137".into(), "10.0.0.0/24".into()], true);
        assert_eq!(d.lines().filter(|l| l.starts_with("Match ")).count(), 1);
        assert!(d.contains("Match User nas-pull\n"));
        assert!(d.contains("\tAllowUsers nas-pull@92.145.152.137 nas-pull@10.0.0.0/24\n"));
        assert!(d.contains("\tPasswordAuthentication yes\n"));
        assert!(d.contains(&format!("\tForceCommand {SHELL}\n")));
        assert!(d.contains(&format!("\tAuthorizedKeysFile {KEYS_FILE}\n")));
        for kw in ["AllowTcpForwarding no", "AllowStreamLocalForwarding no", "AllowAgentForwarding no", "X11Forwarding no", "PermitTTY no", "PermitTunnel no", "KbdInteractiveAuthentication no"] {
            assert!(d.contains(kw), "{kw}");
        }
        let open = render_dropin("nas-pull", &[], false);
        assert!(!open.contains("AllowUsers"));
        assert!(open.contains("\tPasswordAuthentication no\n"));
    }

    #[test]
    fn sudoers_and_shell() {
        let s = render_sudoers("nas-pull");
        assert!(s.ends_with(&format!("nas-pull ALL=(root) NOPASSWD: {WRAPPER}\n")));
        assert!(!SUDOERS.rsplit('/').next().unwrap().contains('.'));
        let sh = render_shell();
        assert!(sh.starts_with("#!/bin/sh\n"));
        assert!(sh.contains(&format!("exec sudo -n {WRAPPER} \"${{SSH_ORIGINAL_COMMAND:-}}\"")));
    }

    #[test]
    fn wrapper_conf_and_keys() {
        let c = render_wrapper_conf("nas-pull", "nas-pull", &[ps("data", "/var/backups/dockpanel"), ps("apps", "/home/b/apps")]);
        assert!(c.contains("\ntag=nas-pull\nuser=nas-pull\nbind=data:/var/backups/dockpanel\nbind=apps:/home/b/apps\n"));
        let (tag, user, paths) = parse_wrapper_conf(&c);
        assert_eq!(tag.as_deref(), Some("nas-pull"));
        assert_eq!(user.as_deref(), Some("nas-pull"));
        assert_eq!(paths, vec![ps("data", "/var/backups/dockpanel"), ps("apps", "/home/b/apps")]);

        let keys = validate_keys(&[ED.into()]).unwrap();
        let open = render_authorized_keys(&keys, &[]);
        assert!(open.contains(&format!("\nrestrict {ED}\n")));
        let ak = render_authorized_keys(&keys, &["92.145.152.137".into(), "10.0.0.0/24".into()]);
        assert!(ak.contains(&format!("\nrestrict,from=\"92.145.152.137,10.0.0.0/24\" {ED}\n")));
        let parsed = parse_authorized_keys(&ak);
        assert_eq!(parsed, vec![(keys[0].fingerprint.clone(), "nas@backup".to_string())]);
    }

    #[test]
    fn legacy_files_parse() {
        assert_eq!(parse_legacy_dropin_user(LEGACY_DROPIN_TEXT).as_deref(), Some("nas-pull"));
        let paths = parse_legacy_wrapper(LEGACY_WRAPPER_TEXT).unwrap();
        assert_eq!(
            paths,
            vec![
                ps("data", "/var/backups/dockpanel"),
                ps("projects", "/home/bastien/projects"),
                ps("apps", "/home/bastien/apps"),
            ]
        );
        assert_eq!(parse_legacy_tag(LEGACY_WRAPPER_TEXT).as_deref(), Some("nas-pull"));
        // chdir decides which bind comes first.
        let moved = LEGACY_WRAPPER_TEXT.replace("--chdir /data", "--chdir /apps");
        assert_eq!(parse_legacy_wrapper(&moved).unwrap()[0].name, "apps");
        assert!(parse_legacy_wrapper("#!/bin/sh\nexit 1\n").is_err());
    }

    #[test]
    fn passwd_status() {
        assert_eq!(parse_passwd_status("nas-pull P 2026-11-20 0 99999 7 -1\n"), "set");
        assert_eq!(parse_passwd_status("nas-pull L 2026-11-20 0 99999 7 -1\n"), "locked");
        assert_eq!(parse_passwd_status("nas-pull NP 2026-11-20 0 99999 7 -1\n"), "none");
        assert_eq!(parse_passwd_status(""), "none");
    }

    fn jl(us: i64, msg: &str, pid: Option<&str>) -> String {
        let mut v = serde_json::json!({ "MESSAGE": msg, "__REALTIME_TIMESTAMP": us.to_string() });
        if let Some(p) = pid {
            v["SYSLOG_PID"] = serde_json::json!(p);
        }
        v.to_string()
    }

    #[test]
    fn last_pull_skips_refused_commands() {
        let t0 = 1_764_000_000_000_000i64;
        let lines = [
            jl(t0, "commande: rsync --server --sender -slWogtpAXre.iLsfxC . /data/", None),
            jl(t0 + 10_000_000, "commande: rsync --server -logDtpre.iLsfxC . /data/", None),
            jl(t0 + 10_000_100, "refusée", None),
            jl(t0 + 20_000_000, "commande: rsync --server --sender --delete . /data/", Some("77")),
            jl(t0 + 20_000_100, "refusée (option --delete)", Some("77")),
        ]
        .join("\n");
        let ev = parse_journal(&lines);
        assert_eq!(ev.len(), 5);
        let lp = last_pull(&ev).unwrap();
        assert_eq!(lp.command, "rsync --server --sender -slWogtpAXre.iLsfxC . /data/");
        assert!(lp.at.ends_with('Z'));
        // The panel's wrapper: a `commande:` with a pid counts only through its
        // explicit acceptance line.
        let unconfirmed = format!("{lines}\n{}", jl(t0 + 30_000_000, "commande: rsync --server --sender -se.LsfxC . /data/", Some("80")));
        assert_eq!(last_pull(&parse_journal(&unconfirmed)).unwrap().command, "rsync --server --sender -slWogtpAXre.iLsfxC . /data/");
        let more = format!("{unconfirmed}\n{}", jl(t0 + 30_000_100, "lecture autorisée: rsync --server --sender -se.LsfxC . /data/", Some("80")));
        assert_eq!(last_pull(&parse_journal(&more)).unwrap().command, "rsync --server --sender -se.LsfxC . /data/");
        assert!(last_pull(&[]).is_none());
    }

    #[test]
    fn apply_script_has_no_percent_and_names_every_file() {
        let s = render_apply_script();
        assert!(!s.contains('%'), "systemd-run would expand it");
        assert!(!s.contains('@'), "placeholder left: {s}");
        for p in [DROPIN, SUDOERS, SHELL, WRAPPER, WRAPPER_CONF, KEYS_FILE, LEGACY_DROPIN, LEGACY_SUDOERS, LEGACY_SHELL, LEGACY_WRAPPER] {
            assert!(s.contains(p), "{p}");
        }
    }

    // ── The wrapper itself, run by /bin/sh against a stub bwrap ──

    struct Harness {
        dir: std::path::PathBuf,
        wrapper: std::path::PathBuf,
    }

    /// A temp dir with data/projects/apps folders, a bwrap stub that prints its
    /// argv, and the production wrapper pointed at both. `conf_body` may use
    /// `@D@` for the temp dir.
    fn harness(conf_body: &str) -> Harness {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ra-wrapper-{}", uuid::Uuid::new_v4().simple()));
        for d in ["data", "projects", "apps"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        // The wrapper compares against realpath, so the temp dir must be canonical.
        let dir = std::fs::canonicalize(&dir).unwrap();
        let conf = dir.join("wrapper.conf");
        std::fs::write(&conf, conf_body.replace("@D@", dir.to_str().unwrap())).unwrap();
        std::fs::set_permissions(&conf, std::fs::Permissions::from_mode(0o644)).unwrap();
        let stub = dir.join("bwrap");
        std::fs::write(&stub, "#!/bin/sh\nfor a; do printf '[%s]' \"$a\"; done\necho\n").unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        let uid = unsafe { libc::geteuid() };
        let wrapper = dir.join("wrapper");
        std::fs::write(&wrapper, render_wrapper_with(conf.to_str().unwrap(), stub.to_str().unwrap(), uid)).unwrap();
        Harness { dir, wrapper }
    }

    impl Harness {
        fn run(&self, cmd: &str) -> (bool, String, String) {
            let out = std::process::Command::new("/bin/sh").arg(&self.wrapper).arg(cmd).output().unwrap();
            (out.status.success(), String::from_utf8_lossy(&out.stdout).into(), String::from_utf8_lossy(&out.stderr).into())
        }
        fn d(&self) -> String {
            self.dir.to_string_lossy().to_string()
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    const STD_CONF: &str = "# conf\ntag=nas-pull\nuser=nas-pull\nbind=data:@D@/data\nbind=projects:@D@/projects\nbind=apps:@D@/apps\n";

    /// Every distinct command seen in 30 days of the production journal that
    /// was accepted, plus the four first observed.
    const REAL_ABB: &[&str] = &[
        "rsync --server --sender -se.LsfxC . /data/",
        "rsync --server --sender -spAe.LsfxC . /data/",
        "rsync --server --sender -slWogtpAXre.iLsfxC . /data/",
        "rsync --server --sender -sXe.LsfxC . /data/",
        "rsync --server --sender -sde.LsfxCIvu",
        "rsync --server --sender -slogDtpre.iLsfxCIvu",
        "rsync --server --sender -s . /",
        "rsync --server --sender -se.LsfxC",
        "rsync --server --sender -slWogtpAXre.iLsfxC . /data/ /projects/ /apps/",
    ];

    #[test]
    fn wrapper_accepts_the_real_abb_commands() {
        let h = harness(STD_CONF);
        let d = h.d();
        for cmd in REAL_ABB {
            let (ok, out, err) = h.run(cmd);
            assert!(ok, "{cmd} refused: {err}");
            assert!(out.contains("[--ro-bind][/usr][/usr]"), "{out}");
            assert!(out.contains(&format!("[--ro-bind][{d}/data][/data]")), "{out}");
            assert!(out.contains(&format!("[--ro-bind][{d}/projects][/projects]")), "{out}");
            assert!(out.contains(&format!("[--ro-bind][{d}/apps][/apps]")), "{out}");
            assert!(out.contains("[--chdir][/data]"), "{out}");
            assert!(out.contains("[--unshare-net]"), "{out}");
            assert!(out.contains("[--cap-drop][ALL][--cap-add][CAP_DAC_READ_SEARCH]"), "{out}");
            assert!(out.contains("[--die-with-parent][--new-session]"), "{out}");
            let tail: String = cmd.split(' ').map(|w| format!("[{w}]")).collect();
            assert!(out.trim_end().ends_with(&format!("[--]{tail}")), "{out}");
        }
    }

    #[test]
    fn wrapper_rejects_writes_deletes_and_shell_tricks() {
        let h = harness(STD_CONF);
        let refused = [
            "",
            "id",
            "rsync --server -slogDtpre.iLsfxCIvu . /data/",
            "rsync --server -logDtpre.iLsfxC . /data/",
            "sh -c id",
            "rsync --server --sender",
            "rsync --server --sender --delete . /data/",
            "rsync --server --sender --del . /data/",
            "rsync --server --sender --delete-after . /data/",
            "rsync --server --sender --remove-source-files . /data/",
            "rsync --server --sender --remove-sent-files . /data/",
            "rsync --server --sender --rsync-path=/bin/sh . /data/",
            "rsync --server --sender --log-file=/tmp/x . /data/",
            "rsync --server --sender --write-batch=x . /data/",
            "rsync --server --sender --files-from=/etc/shadow . /data/",
            "rsync --server --sender --temp-dir=/tmp . /data/",
            "rsync --server --sender --daemon . /data/",
            "rsync --server --sender --config=/tmp/x . /data/",
            "rsync --server --sender -se.LsfxC --daemon . /data/",
            "rsync --server --sender -se.LsfxC --numeric-ids . /data/",
            "rsync --server --sender -se.LsfxC -e ssh . /data/",
            "rsync --server --sender -e ssh . /data/",
            "rsync --server --sender -se.LsfxC . relative/",
            "rsync --server --sender -s-e . /data/",
            "rsync --server --sender -s1 . /data/",
            "rsync --server --sender -T /tmp . /data/",
            "rsync --server --sender -se.LsfxC . /data/; id",
            "rsync --server --sender -se.LsfxC . /data/ | id",
            "rsync --server --sender -se.LsfxC . /data/ && id",
            "rsync --server --sender -se.LsfxC . $(id)",
            "rsync --server --sender -se.LsfxC . `id`",
            "rsync --server --sender -se.LsfxC . /data/ > /tmp/x",
            "rsync --server --sender -se.LsfxC . /data/ < /etc/shadow",
            "rsync --server --sender -se.LsfxC . '/data/'",
            "rsync --server --sender -se.LsfxC . \"/data/\"",
            "rsync --server --sender -se.LsfxC . /da\\ta/",
            "rsync --server --sender -se.LsfxC . ${HOME}",
        ];
        for cmd in refused {
            let (ok, out, _err) = h.run(cmd);
            assert!(!ok, "{cmd:?} accepted: {out}");
            assert!(!out.contains("[--ro-bind]"), "{cmd:?} reached bwrap");
        }
    }

    #[test]
    fn wrapper_refuses_an_unsafe_or_malformed_config() {
        use std::os::unix::fs::PermissionsExt;
        let ok_cmd = "rsync --server --sender -se.LsfxC . /data/";
        for bad in [
            "tag=nas-pull\nbind=data:/srv/a b\n",
            "tag=nas-pull\nbind=data:relative\n",
            "tag=nas;pull\nbind=data:@D@/data\n",
            "tag=nas-pull\nbind=Da ta:@D@/data\n",
            "tag=nas-pull\nrm -rf /\n",
            "tag=nas-pull\n",
            // Re-checked at pull time: missing folder, symlinked folder, forbidden folder.
            "tag=nas-pull\nbind=data:@D@/missing\n",
            "tag=nas-pull\nbind=data:@D@/link\n",
            "tag=nas-pull\nbind=data:/etc\n",
            "tag=nas-pull\nbind=data:/usr/local\n",
        ] {
            let h = harness(bad);
            std::os::unix::fs::symlink("/etc", h.dir.join("link")).unwrap();
            let (ok, out, _) = h.run(ok_cmd);
            assert!(!ok, "{bad:?} accepted: {out}");
            assert!(!out.contains("[--ro-bind]"), "{bad:?} reached bwrap");
        }
        let h = harness(STD_CONF);
        std::fs::set_permissions(h.dir.join("wrapper.conf"), std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(!h.run(ok_cmd).0, "world-writable config accepted");
    }

    #[test]
    fn wrapper_forbidden_rules_match_the_rust_ones() {
        // The shell `forbidden()` and `host_path_forbidden` must agree.
        let probes = [
            "/", "/etc", "/etc/x", "/var", "/var/lib", "/var/lib/docker", "/var/backups", "/var/backups/dockpanel",
            "/home", "/home/bastien", "/home/bastien/projects", "/home/b/.ssh/k", "/usr", "/usr/local/x", "/srv",
            "/srv/x", "/opt", "/opt/x", "/opt/dockpanel/y", "/snap", "/lib64", "/var/log/x", "/data/backups",
        ];
        let script = format!(
            "{}\nfor p; do if forbidden \"$p\"; then echo F; else echo A; fi; done\n",
            render_wrapper()
                .split("\nif [ ! -f \"$CONF\" ]")
                .next()
                .unwrap()
        );
        let out = std::process::Command::new("/bin/sh").arg("-c").arg(&script).arg("sh").args(probes).output().unwrap();
        let got: Vec<String> = String::from_utf8_lossy(&out.stdout).lines().map(String::from).collect();
        let want: Vec<String> = probes.iter().map(|p| if host_path_forbidden(p) { "F".into() } else { "A".into() }).collect();
        assert_eq!(got, want, "{probes:?}");
    }

    #[test]
    fn wrapper_marks_accepted_pulls_with_the_parsed_prefix() {
        assert!(render_wrapper().contains(&format!("log \"{ACCEPTED_PREFIX}$CMD\"")));
    }

    #[test]
    fn hand_made_wrapper_with_unknown_flags_is_not_adopted() {
        let rw = LEGACY_WRAPPER_TEXT.replace("--ro-bind /home/bastien/apps /apps", "--bind /home/bastien/apps /apps");
        assert!(parse_legacy_wrapper(&rw).unwrap_err().contains("--bind"));
        let cap = LEGACY_WRAPPER_TEXT.replace("--new-session", "--new-session --cap-add ALL");
        assert!(parse_legacy_wrapper(&cap).is_err());
        let dev = LEGACY_WRAPPER_TEXT.replace("--dev /dev", "--dev-bind /dev /dev");
        assert!(parse_legacy_wrapper(&dev).is_err());
    }

    #[test]
    fn legacy_keys_are_imported_and_bad_lines_noted() {
        let text = format!("# comment\n{ED}\ncommand=\"x\",no-pty {ED}\nssh-dss AAAA bad\n\nnot a key\n");
        let (keys, notes) = import_legacy_keys(&text);
        assert_eq!(keys, vec![ED.to_string(), ED.to_string()]);
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert_eq!(validate_keys(&keys).unwrap().len(), 1);
    }

    #[test]
    fn hint_is_only_trusted_for_our_accounts() {
        assert_eq!(trusted_user(Some("nas-pull"), Some("nas-pull"), None).as_deref(), Some("nas-pull"));
        assert_eq!(trusted_user(Some("nas-pull"), None, Some("nas-pull")).as_deref(), Some("nas-pull"));
        assert_eq!(trusted_user(Some("bastien"), Some("nas-pull"), Some("nas-pull")), None);
        assert_eq!(trusted_user(Some("root"), Some("root"), None), None);
        assert_eq!(trusted_user(None, Some("nas-pull"), None), None);
    }

    #[test]
    fn disabled_block_and_shell_restore() {
        let d = render_disabled_dropin("nas-pull");
        assert_eq!(d.lines().filter(|l| l.starts_with("Match ")).count(), 1);
        for kw in ["DenyUsers nas-pull", "AuthorizedKeysFile none", "ForceCommand /bin/false", "PubkeyAuthentication no", "PasswordAuthentication no", "AllowTcpForwarding no"] {
            assert!(d.contains(&format!("\t{kw}\n")), "{kw}");
        }
        assert_eq!(shell_to_restore(Some("/bin/bash\n")), "/bin/bash");
        assert_eq!(shell_to_restore(Some("/usr/sbin/nologin")), "/bin/sh");
        assert_eq!(shell_to_restore(Some("bash")), "/bin/sh");
        assert_eq!(shell_to_restore(None), "/bin/sh");
    }

    #[test]
    fn password_hash_uses_100k_rounds() {
        let h = hash_password("a-long-enough-password").unwrap();
        assert!(h.starts_with("$6$rounds=100000$"), "{h}");
    }

    /// Not a unit test: writes the production artifacts (same renderers, same
    /// paths) for the Docker integration test `tests/recovery-access-docker-it.sh`.
    /// Inputs come from RA_* environment variables; does nothing without RA_DUMP_DIR.
    #[test]
    #[ignore]
    fn dump_artifacts_for_integration() {
        let Ok(dir) = std::env::var("RA_DUMP_DIR") else { return };
        let env = |k: &str| std::env::var(k).unwrap_or_default();
        let user = env("RA_USER");
        validate_username(&user).unwrap();
        let ips = validate_ips(&env("RA_IPS").split(',').filter(|s| !s.is_empty()).map(String::from).collect::<Vec<_>>()).unwrap();
        let keys = validate_keys(&env("RA_KEYS").lines().filter(|s| !s.is_empty()).map(String::from).collect::<Vec<_>>()).unwrap();
        let paths: Vec<PathSpec> = env("RA_PATHS")
            .split(',')
            .filter_map(|p| p.split_once(':'))
            .map(|(n, h)| ps(n, h))
            .collect();
        validate_paths_lexical(&paths).unwrap();
        let d = std::path::Path::new(&dir);
        std::fs::create_dir_all(d).unwrap();
        let w = |n: &str, c: String| std::fs::write(d.join(n), c).unwrap();
        w("dropin", render_dropin(&user, &ips, env("RA_PW_AUTH") == "1"));
        w("dropin-disabled", render_disabled_dropin(&user));
        w("sudoers", render_sudoers(&user));
        w("shell", render_shell());
        w("wrapper", render_wrapper());
        w("conf", render_wrapper_conf(&user, &user, &paths));
        w("keys", render_authorized_keys(&keys, &ips));
        w("apply.sh", render_apply_script());
        w("resolve.sh", RESOLVE_SCRIPT.to_string());
        let pw = env("RA_PASSWORD");
        if !pw.is_empty() {
            validate_password(&pw).unwrap();
            w("chpasswd.in", format!("{user}:{}\n", hash_password(&pw).unwrap()));
        }
    }
}
