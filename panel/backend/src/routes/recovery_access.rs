//! `/api/recovery-access`: "Accès de récupération" - the restricted account an
//! external NAS (Synology Active Backup for Business) uses to PULL backups of
//! this server over SSH/rsync, read-only, in a bubblewrap jail.
//!
//! Admin-only. One settings row (`recovery_access_settings`, id = 1) for the
//! panel's OWN server - the local agent; the contract carries no server id.
//! The database holds what the panel wants; the agent
//! (`/recovery-access/*`, `panel/agent/src/services/recovery_access.rs`) owns
//! the files, the account, the password and the journal, and every live field
//! of the response comes from it.
//!
//! The password is passed straight through to the agent: never stored, never
//! logged, never written to the audit trail. Refusals are `{"error": "<French
//! sentence>"}`; agent 4xx answers are relayed with their status and sentence
//! by `agent_error` (400 invalid value, 409 state conflict, 422 configuration
//! refused by sshd/visudo with the previous files restored).

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

use crate::auth::{AdminUser, Claims};
use crate::error::{agent_error, err, internal_error, ApiError};
use crate::services::activity;
use crate::AppState;

/// Applying spawns several privileged steps on the agent (path resolution,
/// account creation, install + `sshd -t`/`visudo`, reload).
const APPLY_TIMEOUT_SECS: u64 = 180;

pub const MAX_PATHS: usize = 16;
pub const MAX_IPS: usize = 64;
pub const MAX_KEYS: usize = 32;
pub const MAX_ALERT_HOURS: i32 = 24 * 365;

const RESERVED_USERNAMES: &[&str] = &[
    "root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news", "uucp",
    "proxy", "www-data", "backup", "list", "irc", "gnats", "nobody", "nogroup", "sshd",
    "messagebus", "syslog", "systemd-network", "systemd-resolve", "systemd-timesync", "_apt",
    "nginx", "apache", "apache2", "httpd", "postfix", "dovecot", "vmail", "mysql", "mariadb",
    "postgres", "docker", "ftp", "sftp", "admin", "administrator", "dockpanel", "cyberhunter",
    "ubuntu", "debian", "operator", "sftp_sites",
];


#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PathSpec {
    pub name: String,
    pub host_path: String,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SettingsRow {
    pub enabled: bool,
    pub managed: bool,
    pub username: String,
    /// JSON array of `PathSpec`.
    pub paths: String,
    pub allowed_ips: Vec<String>,
    pub ssh_public_keys: Vec<String>,
    pub alert_after_hours: Option<i32>,
    pub enabled_at: Option<DateTime<Utc>>,
}

impl SettingsRow {
    pub fn path_list(&self) -> Vec<PathSpec> {
        serde_json::from_str(&self.paths).unwrap_or_default()
    }
}

pub async fn load(db: &sqlx::PgPool) -> Result<SettingsRow, sqlx::Error> {
    // The migration seeds the row; the insert covers a database restored from
    // before it, without ever overwriting a stored row.
    sqlx::query("INSERT INTO recovery_access_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING")
        .execute(db)
        .await?;
    sqlx::query_as(
        "SELECT enabled, managed, username, paths, allowed_ips, ssh_public_keys, alert_after_hours, enabled_at \
         FROM recovery_access_settings WHERE id = 1",
    )
    .fetch_one(db)
    .await
}

async fn save(db: &sqlx::PgPool, r: &SettingsRow) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE recovery_access_settings SET enabled = $1, managed = $2, username = $3, paths = $4, \
         allowed_ips = $5, ssh_public_keys = $6, alert_after_hours = $7, enabled_at = $8, updated_at = NOW() \
         WHERE id = 1",
    )
    .bind(r.enabled)
    .bind(r.managed)
    .bind(&r.username)
    .bind(&r.paths)
    .bind(&r.allowed_ips)
    .bind(&r.ssh_public_keys)
    .bind(r.alert_after_hours)
    .bind(r.enabled_at)
    .execute(db)
    .await
    .map(|_| ())
}

// ── Validation (pure) ──────────────────────────────────────────────────

fn printable(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(80).collect()
}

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

/// An address, or a network whose host bits are zero; canonical spelling.
pub fn parse_ip_or_cidr(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    let bad = || format!("Adresse IP ou réseau invalide : « {} ».", printable(s));
    if s.is_empty() {
        return Err(bad());
    }
    let Some((addr, prefix)) = s.split_once('/') else {
        return s.parse::<IpAddr>().map(|ip| ip.to_string()).map_err(|_| bad());
    };
    let ip: IpAddr = addr.parse().map_err(|_| bad())?;
    if prefix.is_empty() || prefix.len() > 3 || !prefix.bytes().all(|c| c.is_ascii_digit()) {
        return Err(bad());
    }
    let p: u8 = prefix.parse().map_err(|_| bad())?;
    let net = match ip {
        IpAddr::V4(v4) if p <= 32 => {
            let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
            IpAddr::V4((u32::from(v4) & mask).into())
        }
        IpAddr::V6(v6) if p <= 128 => {
            let mask = if p == 0 { 0 } else { u128::MAX << (128 - p) };
            IpAddr::V6((u128::from(v6) & mask).into())
        }
        _ => return Err(bad()),
    };
    if net != ip {
        return Err(format!("« {} » n'est pas une adresse de réseau (attendu {net}/{p}).", printable(s)));
    }
    Ok(format!("{ip}/{p}"))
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

/// Host directories that may never be exposed, nor anything under them, nor
/// any ancestor of them (binding `/var` would expose `/var/lib/dockpanel`).
/// Kept identical to the agent's copy (a test below compares them).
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

/// `true` when exposing `canonical` would expose a forbidden directory. The agent re-checks the
/// RESOLVED path (symlinks followed) and the wrapper again at every pull.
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

/// Trimmed, de-slashed copies; existence and symlinks are the agent's job.
pub fn validate_paths(paths: &[PathSpec]) -> Result<Vec<PathSpec>, String> {
    if paths.is_empty() {
        return Err("Indiquez au moins un dossier à exposer.".into());
    }
    if paths.len() > MAX_PATHS {
        return Err(format!("Au plus {MAX_PATHS} dossiers exposés."));
    }
    let mut out: Vec<PathSpec> = Vec::new();
    for p in paths {
        let name = p.name.trim();
        if !valid_path_name(name) {
            return Err(format!(
                "Nom de dossier invalide « {} » : lettres minuscules, chiffres, « _ » et « - » (32 au plus).",
                printable(name)
            ));
        }
        if matches!(name, "usr" | "bin" | "sbin" | "lib" | "lib64" | "proc" | "dev" | "tmp") {
            return Err(format!("Le nom « {name} » est réservé dans l'environnement isolé."));
        }
        if out.iter().any(|o| o.name == name) {
            return Err(format!("Le nom de dossier « {name} » est utilisé deux fois."));
        }
        let raw = p.host_path.trim();
        if !raw.starts_with('/') {
            return Err(format!("Le chemin « {} » doit être absolu.", printable(raw)));
        }
        if raw.len() > 255
            || !raw.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'@' | b'+' | b'-'))
        {
            return Err(format!(
                "Le chemin « {} » contient des caractères non autorisés (lettres, chiffres, . _ / @ + - uniquement).",
                printable(raw)
            ));
        }
        if raw.split('/').any(|c| c == "..") {
            return Err(format!("Le chemin « {} » ne doit pas contenir « .. ».", printable(raw)));
        }
        let mut host = raw.trim_end_matches('/').to_string();
        while host.contains("//") {
            host = host.replace("//", "/");
        }
        if host.is_empty() || host_path_forbidden(&host) {
            return Err(format!("Le chemin « {} » ne peut pas être exposé (dossier système ou du panel).", printable(raw)));
        }
        out.push(PathSpec { name: name.to_string(), host_path: host });
    }
    Ok(out)
}

fn read_ssh_string(buf: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let len = u32::from_be_bytes(buf.get(*pos..*pos + 4)?.try_into().ok()?) as usize;
    *pos += 4;
    let v = buf.get(*pos..*pos + len)?.to_vec();
    *pos += len;
    Some(v)
}

/// `SHA256:<base64>` fingerprint of a public key blob, as `ssh-keygen -l`.
pub fn fingerprint(blob: &[u8]) -> String {
    use base64::Engine;
    use sha2::Digest;
    format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(sha2::Sha256::digest(blob))
    )
}

/// Validate one `<type> <base64> [comment]` line (no options) and return it
/// normalised with its fingerprint. ssh-ed25519, ssh-rsa ≥ 2048 bits, ecdsa.
pub fn parse_public_key(raw: &str) -> Result<(String, String), String> {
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
    if !["ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"].contains(&kind) {
        return Err(bad("type non pris en charge : ssh-ed25519, ssh-rsa ou ecdsa uniquement, sans options"));
    }
    if b64.is_empty() || b64.len() > 4096 {
        return Err(bad("contenu manquant"));
    }
    let blob = base64::engine::general_purpose::STANDARD.decode(b64).map_err(|_| bad("base64 illisible"))?;
    let mut pos = 0;
    if read_ssh_string(&blob, &mut pos).as_deref() != Some(kind.as_bytes()) {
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
            read_ssh_string(&blob, &mut pos).ok_or_else(|| bad("structure"))?;
            let n = read_ssh_string(&blob, &mut pos).ok_or_else(|| bad("structure"))?;
            if pos != blob.len() {
                return Err(bad("structure rsa"));
            }
            if n.iter().skip_while(|b| **b == 0).count() * 8 < 2048 {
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
    let normalised = if comment.is_empty() { format!("{kind} {b64}") } else { format!("{kind} {b64} {comment}") };
    Ok((normalised, fingerprint(&blob)))
}

/// The whole key set (PUT replaces it); duplicates by fingerprint dropped.
pub fn validate_keys(keys: &[String]) -> Result<Vec<String>, String> {
    if keys.len() > MAX_KEYS {
        return Err(format!("Au plus {MAX_KEYS} clés SSH."));
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for k in keys {
        let (line, fp) = parse_public_key(k)?;
        if !out.iter().any(|(_, f)| *f == fp) {
            out.push((line, fp));
        }
    }
    Ok(out.into_iter().map(|(l, _)| l).collect())
}

pub fn validate_alert_hours(h: Option<i32>) -> Result<Option<i32>, String> {
    match h {
        Some(v) if !(1..=MAX_ALERT_HOURS).contains(&v) => {
            Err(format!("Le délai d'alerte doit être compris entre 1 et {MAX_ALERT_HOURS} heures."))
        }
        other => Ok(other),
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

// ── Response ───────────────────────────────────────────────────────────

/// Merge the stored settings with the agent's live view into the contract's
/// GET shape.
pub fn view(row: &SettingsRow, live: &serde_json::Value) -> serde_json::Value {
    let agent_managed = live["managed"].as_bool().unwrap_or(false);
    let legacy_detected = live["legacy_detected"].as_bool().unwrap_or(false);
    let legacy_live = legacy_detected && !agent_managed && !row.managed;
    let (username, paths) = if legacy_live {
        (
            live["legacy"]["username"].as_str().unwrap_or(&row.username).to_string(),
            serde_json::from_value::<Vec<PathSpec>>(live["legacy"]["paths"].clone()).unwrap_or_default(),
        )
    } else {
        (row.username.clone(), row.path_list())
    };
    let pick = |k: &str, default: serde_json::Value| {
        let v = &live[k];
        if v.is_null() { default } else { v.clone() }
    };
    serde_json::json!({
        // What is live on the box: the panel's files, or the hand-made ones.
        "enabled": agent_managed || legacy_live,
        "managed": row.managed,
        "legacy_detected": legacy_detected && !agent_managed,
        "username": username,
        "paths": paths,
        "allowed_ips": if legacy_live { Vec::new() } else { row.allowed_ips.clone() },
        "password_status": live["password_status"].as_str().unwrap_or("none"),
        "ssh_keys": pick("ssh_keys", serde_json::json!([])),
        "alert_after_hours": row.alert_after_hours,
        "last_pull": pick("last_pull", serde_json::Value::Null),
        "recent_events": pick("recent_events", serde_json::json!([])),
    })
}

fn status_path(row: &SettingsRow) -> String {
    if row.managed {
        format!("/recovery-access/status?username={}", urlencoding::encode(&row.username))
    } else {
        "/recovery-access/status".to_string()
    }
}

async fn live(state: &AppState, row: &SettingsRow) -> Result<serde_json::Value, ApiError> {
    state
        .agents
        .local()
        .get(&status_path(row))
        .await
        .map_err(|e| agent_error("Recovery access status", e))
}

async fn respond(state: &AppState, row: &SettingsRow) -> Result<Json<serde_json::Value>, ApiError> {
    let l = live(state, row).await?;
    Ok(Json(view(row, &l)))
}

fn bad(msg: String) -> ApiError {
    err(StatusCode::BAD_REQUEST, &msg)
}

async fn audit(state: &AppState, claims: &Claims, headers: &HeaderMap, action: &str, target: &str, details: &str) {
    let ip = crate::routes::client_ip(headers);
    activity::log_activity(
        &state.db, claims.sub, &claims.email, action,
        Some("recovery_access"), Some(target), Some(details), ip.as_deref(), claims.key_id,
    )
    .await;
    crate::services::security_hardening::audit_log(
        &state.db, action, Some(&claims.email), ip.as_deref(),
        Some("recovery_access"), Some(target), Some(details), None, "warning", claims.key_id,
    )
    .await;
}

fn apply_body(row: &SettingsRow) -> serde_json::Value {
    serde_json::json!({
        "username": row.username,
        "paths": row.path_list(),
        "allowed_ips": row.allowed_ips,
        "ssh_public_keys": row.ssh_public_keys,
    })
}

/// Re-install the stored configuration (the Match block's
/// `PasswordAuthentication` follows the password status).
async fn reapply(state: &AppState, row: &SettingsRow) -> Result<(), ApiError> {
    if row.enabled && row.managed {
        state
            .agents
            .local()
            .post_long("/recovery-access/apply", Some(apply_body(row)), APPLY_TIMEOUT_SECS)
            .await
            .map_err(|e| agent_error("Recovery access re-apply", e))?;
    }
    Ok(())
}

// ── Handlers ───────────────────────────────────────────────────────────

/// GET /api/recovery-access
pub async fn get(State(state): State<AppState>, AdminUser(_claims): AdminUser) -> Result<Json<serde_json::Value>, ApiError> {
    let row = load(&state.db).await.map_err(|e| internal_error("recovery access", e))?;
    respond(&state, &row).await
}

#[derive(Deserialize)]
pub struct PutRequest {
    pub enabled: bool,
    pub username: String,
    pub paths: Vec<PathSpec>,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    /// The WHOLE key set: an empty list removes every key.
    #[serde(default)]
    pub ssh_public_keys: Vec<String>,
    #[serde(default)]
    pub alert_after_hours: Option<i32>,
}

/// PUT /api/recovery-access
pub async fn put(
    State(state): State<AppState>,
    AdminUser(claims): AdminUser,
    headers: HeaderMap,
    Json(body): Json<PutRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let username = body.username.trim().to_string();
    validate_username(&username).map_err(bad)?;
    let paths = validate_paths(&body.paths).map_err(bad)?;
    let ips = validate_ips(&body.allowed_ips).map_err(bad)?;
    let keys = validate_keys(&body.ssh_public_keys).map_err(bad)?;
    let hours = validate_alert_hours(body.alert_after_hours).map_err(bad)?;

    let current = load(&state.db).await.map_err(|e| internal_error("recovery access", e))?;
    let renaming = !current.managed || username != current.username;
    if !current.managed || renaming {
        let path = format!(
            "{}{}probe={}",
            status_path(&current),
            if current.managed { "&" } else { "?" },
            urlencoding::encode(&username)
        );
        let l = state
            .agents
            .local()
            .get(&path)
            .await
            .map_err(|e| agent_error("Recovery access status", e))?;
        if !current.managed
            && l["legacy_detected"].as_bool().unwrap_or(false)
            && !l["managed"].as_bool().unwrap_or(false)
        {
            // Saving (or disabling) before adopting would rewrite or delete the
            // hand-made files the NAS is using right now.
            return Err(err(
                StatusCode::CONFLICT,
                "Une configuration manuelle (nas-pull) est présente sur ce serveur : adoptez-la d'abord.",
            ));
        }
        // Never point the access at someone's real account, not even while
        // saving it disabled.
        if renaming && l["probe_exists"].as_bool().unwrap_or(false) && l["managed_user"].as_str() != Some(username.as_str()) {
            return Err(bad(format!(
                "Le compte « {username} » existe déjà sur le serveur et n'est pas géré par le panel."
            )));
        }
    }

    let mut next = SettingsRow {
        enabled: body.enabled,
        managed: current.managed,
        username: username.clone(),
        paths: serde_json::to_string(&paths).unwrap_or_else(|_| "[]".into()),
        allowed_ips: ips.clone(),
        ssh_public_keys: keys.clone(),
        alert_after_hours: hours,
        enabled_at: current.enabled_at,
    };

    let agent = state.agents.local();
    if body.enabled {
        agent
            .post_long("/recovery-access/apply", Some(apply_body(&next)), APPLY_TIMEOUT_SECS)
            .await
            .map_err(|e| agent_error("Recovery access apply", e))?;
        next.managed = true;
        if !current.enabled || current.enabled_at.is_none() {
            next.enabled_at = Some(Utc::now());
        }
    } else if current.managed {
        agent
            .post_long(
                "/recovery-access/disable",
                Some(serde_json::json!({ "username": current.username })),
                APPLY_TIMEOUT_SECS,
            )
            .await
            .map_err(|e| agent_error("Recovery access disable", e))?;
    }
    save(&state.db, &next).await.map_err(|e| internal_error("recovery access save", e))?;

    let details = format!(
        "enabled={} user={} paths={} allowed_ips={} keys={} alert_after_hours={}",
        next.enabled,
        next.username,
        paths.iter().map(|p| format!("{}={}", p.name, p.host_path)).collect::<Vec<_>>().join(","),
        if ips.is_empty() { "any".to_string() } else { ips.join(",") },
        keys.len(),
        hours.map(|h| h.to_string()).unwrap_or_else(|| "off".into()),
    );
    audit(&state, &claims, &headers, "recovery_access.update", &next.username, &details).await;
    respond(&state, &next).await
}

/// Deliberately no `Debug`: the password must never reach a log line.
#[derive(Deserialize)]
pub struct PasswordRequest {
    pub password: String,
}

fn require_managed(row: &SettingsRow) -> Result<(), ApiError> {
    if row.managed {
        Ok(())
    } else {
        Err(err(StatusCode::CONFLICT, "Activez ou adoptez d'abord l'accès de récupération."))
    }
}

/// POST /api/recovery-access/password - passed through to `chpasswd`, never stored.
pub async fn set_password(
    State(state): State<AppState>,
    AdminUser(claims): AdminUser,
    headers: HeaderMap,
    Json(body): Json<PasswordRequest>,
) -> Result<StatusCode, ApiError> {
    validate_password(&body.password).map_err(bad)?;
    let row = load(&state.db).await.map_err(|e| internal_error("recovery access", e))?;
    require_managed(&row)?;
    state
        .agents
        .local()
        .post_long(
            "/recovery-access/password",
            Some(serde_json::json!({ "username": row.username, "password": body.password })),
            APPLY_TIMEOUT_SECS,
        )
        .await
        .map_err(|e| agent_error("Recovery access password", e))?;
    audit(&state, &claims, &headers, "recovery_access.password_set", &row.username, "password changed").await;
    reapply(&state, &row).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// POST /api/recovery-access/password/lock
pub async fn lock_password(
    State(state): State<AppState>,
    AdminUser(claims): AdminUser,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let row = load(&state.db).await.map_err(|e| internal_error("recovery access", e))?;
    require_managed(&row)?;
    state
        .agents
        .local()
        .post_long(
            "/recovery-access/password/lock",
            Some(serde_json::json!({ "username": row.username })),
            APPLY_TIMEOUT_SECS,
        )
        .await
        .map_err(|e| agent_error("Recovery access lock", e))?;
    audit(&state, &claims, &headers, "recovery_access.password_lock", &row.username, "password locked").await;
    reapply(&state, &row).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// POST /api/recovery-access/adopt - take over the hand-made files in one step.
pub async fn adopt(
    State(state): State<AppState>,
    AdminUser(claims): AdminUser,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let current = load(&state.db).await.map_err(|e| internal_error("recovery access", e))?;
    let l = state
        .agents
        .local()
        .post_long(
            "/recovery-access/adopt-legacy",
            Some(serde_json::json!({
                "allowed_ips": current.allowed_ips,
                "ssh_public_keys": current.ssh_public_keys,
            })),
            APPLY_TIMEOUT_SECS,
        )
        .await
        .map_err(|e| agent_error("Recovery access adopt", e))?;
    let username = l["username"].as_str().unwrap_or("").to_string();
    let paths: Vec<PathSpec> = serde_json::from_value(l["paths"].clone()).unwrap_or_default();
    if validate_username(&username).is_err() || paths.is_empty() {
        return Err(internal_error("recovery access adopt", "agent answered without account or paths"));
    }
    // Keys found in the hand-made account's ~/.ssh/authorized_keys (validated by
    // the agent) join the stored set.
    let mut key_lines = current.ssh_public_keys.clone();
    let imported: Vec<String> = l["imported_keys"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();
    key_lines.extend(imported.iter().cloned());
    let keys = validate_keys(&key_lines).unwrap_or_else(|_| current.ssh_public_keys.clone());
    let skipped = l["adopt_notes"].as_array().map(|a| a.len()).unwrap_or(0);
    let next = SettingsRow {
        enabled: true,
        managed: true,
        username: username.clone(),
        paths: serde_json::to_string(&paths).unwrap_or_else(|_| "[]".into()),
        ssh_public_keys: keys,
        enabled_at: Some(Utc::now()),
        ..current
    };
    save(&state.db, &next).await.map_err(|e| internal_error("recovery access save", e))?;
    let details = format!(
        "adopted hand-made setup: user={username} paths={} keys_imported={} keys_skipped={skipped}",
        paths.iter().map(|p| format!("{}={}", p.name, p.host_path)).collect::<Vec<_>>().join(","),
        imported.len()
    );
    audit(&state, &claims, &headers, "recovery_access.adopt", &username, &details).await;
    Ok(Json(view(&next, &l)))
}

/// DELETE /api/recovery-access - remove the files, reload sshd, lock the
/// password; the account and its home stay.
pub async fn disable(
    State(state): State<AppState>,
    AdminUser(claims): AdminUser,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let row = load(&state.db).await.map_err(|e| internal_error("recovery access", e))?;
    if !row.managed {
        // Same rule as PUT: the hand-made files are only ever touched through
        // an adoption, never deleted from under the NAS by a stray disable.
        let l = live(&state, &row).await?;
        if l["legacy_detected"].as_bool().unwrap_or(false) && !l["managed"].as_bool().unwrap_or(false) {
            return Err(err(
                StatusCode::CONFLICT,
                "Une configuration manuelle (nas-pull) est présente sur ce serveur : adoptez-la d'abord.",
            ));
        }
    }
    let body = if row.managed {
        serde_json::json!({ "username": row.username })
    } else {
        serde_json::json!({})
    };
    state
        .agents
        .local()
        .post_long("/recovery-access/disable", Some(body), APPLY_TIMEOUT_SECS)
        .await
        .map_err(|e| agent_error("Recovery access disable", e))?;
    let next = SettingsRow { enabled: false, ..row };
    save(&state.db, &next).await.map_err(|e| internal_error("recovery access save", e))?;
    audit(&state, &claims, &headers, "recovery_access.disable", &next.username, "disabled, password locked").await;
    Ok(StatusCode::NO_CONTENT)
}

// ── Staleness (used by the alert engine) ───────────────────────────────

#[derive(Debug, PartialEq, Eq)]
pub enum Staleness {
    /// No pull for `hours` (≥ the threshold).
    Stale { hours: i64 },
    Fresh,
    /// Not watched (disabled, no threshold, nothing to measure from).
    Off,
}

/// Measured from the newest of the last accepted pull and the time the access
/// was enabled - a freshly enabled access is not stale before its first window.
pub fn staleness(
    now: DateTime<Utc>,
    enabled: bool,
    alert_after_hours: Option<i32>,
    enabled_at: Option<DateTime<Utc>>,
    last_pull: Option<DateTime<Utc>>,
) -> Staleness {
    let Some(h) = alert_after_hours.filter(|h| *h > 0) else { return Staleness::Off };
    if !enabled {
        return Staleness::Off;
    }
    let Some(reference) = [enabled_at, last_pull].into_iter().flatten().max() else { return Staleness::Off };
    let age = now.signed_duration_since(reference);
    if age >= chrono::Duration::hours(h as i64) {
        Staleness::Stale { hours: age.num_hours() }
    } else {
        Staleness::Fresh
    }
}

/// Where the panel's agent writes every backup (BACKUP_DIR in the agent).
const BACKUP_DIR: &str = "/var/backups/dockpanel";
/// How recent a pull must be when no staleness threshold is set.
const DEFAULT_PULL_MAX_AGE_HOURS: i64 = 48;

/// The last accepted pull, when it shows that the backup folder is being
/// fetched: access enabled and managed, the whole folder exposed, and a pull
/// younger than the staleness threshold. Unlike [`staleness`], the enable time
/// does not count - only a real pull takes backups off the server.
pub fn recent_backup_pull(row: &SettingsRow, live: &serde_json::Value, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    if !row.enabled || !row.managed || !live["managed"].as_bool().unwrap_or(false) {
        return None;
    }
    if !row.path_list().iter().any(|p| p.host_path.trim_end_matches('/') == BACKUP_DIR) {
        return None;
    }
    let at = DateTime::parse_from_rfc3339(live["last_pull"]["at"].as_str()?).ok()?.with_timezone(&Utc);
    let max = row.alert_after_hours.filter(|h| *h > 0).map_or(DEFAULT_PULL_MAX_AGE_HOURS, i64::from);
    (now.signed_duration_since(at) < chrono::Duration::hours(max)).then_some(at)
}

/// [`recent_backup_pull`] for the backup preflight, formatted for display.
/// `None` on any doubt, so the local-only warning stays. A policy archives its
/// owner's sites on every server while the NAS only reads this one, so any
/// other server also means `None`.
pub async fn backups_pulled_at(state: &AppState) -> Option<String> {
    let row = load(&state.db).await.ok()?;
    if !row.enabled || !row.managed {
        return None;
    }
    let (remote,): (bool,) = sqlx::query_as("SELECT EXISTS (SELECT 1 FROM servers WHERE is_local IS NOT TRUE)")
        .fetch_one(&state.db)
        .await
        .ok()?;
    if remote {
        return None;
    }
    let l = live(state, &row).await.ok()?;
    recent_backup_pull(&row, &l, Utc::now()).map(|at| at.format("%Y-%m-%d %H:%M UTC").to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_backup_pull_counts_only_when_recent_and_covering() {
        let now = Utc::now();
        let live = |hours: i64| serde_json::json!({
            "managed": true,
            "last_pull": { "at": (now - chrono::Duration::hours(hours)).to_rfc3339(), "command": "rsync" },
        });
        let mut r = row();
        r.enabled = true;
        r.managed = true;
        r.enabled_at = Some(now);
        r.alert_after_hours = Some(30);
        r.paths = r#"[{"name":"data","host_path":"/var/backups/dockpanel"}]"#.into();
        assert!(recent_backup_pull(&r, &live(16), now).is_some());
        assert!(recent_backup_pull(&r, &live(30), now).is_none(), "late");
        r.alert_after_hours = None;
        assert!(recent_backup_pull(&r, &live(47), now).is_some());
        assert!(recent_backup_pull(&r, &live(48), now).is_none(), "default limit");
        // Just enabled, never pulled.
        let never = serde_json::json!({ "managed": true, "last_pull": null });
        assert!(recent_backup_pull(&r, &never, now).is_none());
        let unmanaged = serde_json::json!({ "managed": false, "last_pull": live(1)["last_pull"] });
        assert!(recent_backup_pull(&r, &unmanaged, now).is_none());

        for paths in [r#"[{"name":"d","host_path":"/var/backups/dockpanel/sites"}]"#, r#"[{"name":"d","host_path":"/srv/x"}]"#, "[]"] {
            let mut p = r.clone();
            p.paths = paths.into();
            assert!(recent_backup_pull(&p, &live(1), now).is_none(), "{paths}");
        }
        r.enabled = false;
        assert!(recent_backup_pull(&r, &live(1), now).is_none());
    }

    const ED: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl nas@backup";

    fn ps(n: &str, h: &str) -> PathSpec {
        PathSpec { name: n.into(), host_path: h.into() }
    }

    #[test]
    fn usernames() {
        assert!(validate_username("nas-pull").is_ok());
        assert!(validate_username("_x").is_ok());
        for bad in ["", "Nas", "9a", "-a", "a.b", "a b", "a;b", "a\n", &"a".repeat(33), "root", "www-data"] {
            assert!(validate_username(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn ips() {
        assert_eq!(validate_ips(&["92.145.152.137".into(), "10.0.0.0/24".into(), "10.0.0.0/24".into()]).unwrap(), vec!["92.145.152.137", "10.0.0.0/24"]);
        assert_eq!(parse_ip_or_cidr("2001:DB8::/32").unwrap(), "2001:db8::/32");
        for bad in ["", "1.2.3", "1.2.3.4/33", "10.0.0.1/24", "a.b.c.d", "1.2.3.4/", "::/200", "1.2.3.4,5.6.7.8"] {
            assert!(parse_ip_or_cidr(bad).is_err(), "{bad:?}");
        }
        assert!(validate_ips(&vec!["1.1.1.1".to_string(); MAX_IPS + 1]).is_err());
    }

    #[test]
    fn paths() {
        let ok = validate_paths(&[ps("data", "/var/backups/dockpanel/"), ps("apps", "/home//bastien/apps")]).unwrap();
        assert_eq!(ok, vec![ps("data", "/var/backups/dockpanel"), ps("apps", "/home/bastien/apps")]);
        for (n, h) in [
            ("data", "/"), ("data", "/etc"), ("data", "/etc/dockpanel/x"), ("data", "/root"), ("data", "/proc/1"),
            ("data", "/sys"), ("data", "/dev/shm"), ("data", "/boot"), ("data", "/var/lib/dockpanel"), ("data", "/var"),
            ("data", "/opt"), ("data", "x/y"), ("data", "/a b"), ("data", "/a$b"), ("data", "/a/../etc"), ("Data", "/srv"),
            ("tmp", "/srv"), ("", "/srv"), ("a/b", "/srv"),
        ] {
            assert!(validate_paths(&[ps(n, h)]).is_err(), "{n} {h}");
        }
        assert!(validate_paths(&[]).is_err());
        assert!(validate_paths(&[ps("a", "/srv/1"), ps("a", "/srv/2")]).is_err());
    }

    #[test]
    fn keys() {
        let k = validate_keys(&[format!("  {ED}  "), ED.into()]).unwrap();
        assert_eq!(k, vec![ED.to_string()]);
        let (_, fp) = parse_public_key(ED).unwrap();
        assert!(fp.starts_with("SHA256:") && fp.len() == 50);
        assert!(parse_public_key(&format!("restrict {ED}")).is_err());
        assert!(parse_public_key("ssh-dss AAAA").is_err());
        assert!(parse_public_key(&ED.replacen("ssh-ed25519", "ssh-rsa", 1)).is_err());
        assert!(validate_keys(&[]).unwrap().is_empty());
    }

    #[test]
    fn forbidden_rules() {
        for p in ["/", "/etc", "/var", "/var/lib", "/var/backups", "/var/lib/docker/x", "/var/lib/mysql", "/var/log",
                  "/var/spool", "/usr", "/usr/local", "/home", "/home/bastien", "/home/b/.ssh", "/bin", "/lib64", "/snap", "/srv", "/opt"] {
            assert!(host_path_forbidden(p), "{p} allowed");
        }
        for p in ["/var/backups/dockpanel", "/home/bastien/projects", "/home/bastien/apps", "/srv/backups", "/opt/data"] {
            assert!(!host_path_forbidden(p), "{p} refused");
        }
    }

    /// The agent enforces the same lists on the resolved path and at every
    /// pull; the two crates cannot share a constant, so compare the sources.
    #[test]
    fn forbidden_lists_match_the_agent() {
        fn list(src: &str, name: &str) -> String {
            let start = src.find(&format!("pub const {name}: &[&str] = &[")).unwrap_or_else(|| panic!("{name} missing"));
            let rest = &src[start..];
            let end = rest.find("];").unwrap();
            rest[..end].split_whitespace().collect::<Vec<_>>().join(" ")
        }
        let agent = include_str!("../../../agent/src/services/recovery_access.rs");
        let backend = include_str!("recovery_access.rs");
        for name in ["FORBIDDEN_TREES", "FORBIDDEN_EXACT"] {
            assert_eq!(list(agent, name), list(backend, name), "{name} differs between agent and backend");
        }
    }

    #[test]
    fn alert_hours_and_password() {
        assert_eq!(validate_alert_hours(None).unwrap(), None);
        assert_eq!(validate_alert_hours(Some(30)).unwrap(), Some(30));
        assert!(validate_alert_hours(Some(0)).is_err());
        assert!(validate_alert_hours(Some(MAX_ALERT_HOURS + 1)).is_err());
        assert!(validate_password("short").is_err());
        assert!(validate_password("twelve-chars").is_ok());
        assert!(validate_password("line\nbreak-password").is_err());
    }

    #[test]
    fn staleness_rules() {
        let now = Utc::now();
        let h = |n: i64| now - chrono::Duration::hours(n);
        assert_eq!(staleness(now, true, None, Some(h(100)), None), Staleness::Off);
        assert_eq!(staleness(now, false, Some(30), Some(h(100)), None), Staleness::Off);
        // Freshly enabled, never pulled: not stale yet.
        assert_eq!(staleness(now, true, Some(30), Some(h(2)), None), Staleness::Fresh);
        // Enabled long ago, never pulled.
        assert_eq!(staleness(now, true, Some(30), Some(h(40)), None), Staleness::Stale { hours: 40 });
        // Pulled recently.
        assert_eq!(staleness(now, true, Some(30), Some(h(400)), Some(h(3))), Staleness::Fresh);
        // Last pull too old.
        assert_eq!(staleness(now, true, Some(30), Some(h(400)), Some(h(31))), Staleness::Stale { hours: 31 });
        assert_eq!(staleness(now, true, Some(30), None, None), Staleness::Off);
    }

    fn row() -> SettingsRow {
        SettingsRow {
            enabled: true,
            managed: true,
            username: "nas-pull".into(),
            paths: r#"[{"name":"data","host_path":"/var/backups/dockpanel"}]"#.into(),
            allowed_ips: vec!["10.0.0.0/24".into()],
            ssh_public_keys: vec![],
            alert_after_hours: Some(30),
            enabled_at: None,
        }
    }

    #[test]
    fn view_shape() {
        let live = serde_json::json!({
            "managed": true, "legacy_detected": false, "password_status": "set",
            "ssh_keys": [{"fingerprint": "SHA256:x", "comment": "c"}],
            "last_pull": {"at": "2026-11-29T10:00:00Z", "command": "rsync --server --sender -se.LsfxC . /data/"},
            "recent_events": [{"at": "2026-11-29T10:00:00Z", "message": "commande: …"}],
        });
        let v = view(&row(), &live);
        for k in ["enabled", "managed", "legacy_detected", "username", "paths", "allowed_ips", "password_status", "ssh_keys", "alert_after_hours", "last_pull", "recent_events"] {
            assert!(v.get(k).is_some(), "{k}");
        }
        assert_eq!(v["enabled"], true);
        assert_eq!(v["paths"][0]["host_path"], "/var/backups/dockpanel");
        assert_eq!(v["password_status"], "set");

        // Hand-made setup not adopted yet: its account and binds are shown.
        let mut r = row();
        r.managed = false;
        r.enabled = false;
        let live = serde_json::json!({
            "managed": false, "legacy_detected": true, "password_status": "set",
            "legacy": {"username": "nas-pull", "paths": [{"name": "data", "host_path": "/var/backups/dockpanel"}, {"name": "apps", "host_path": "/home/b/apps"}]},
            "ssh_keys": [], "last_pull": null, "recent_events": [],
        });
        let v = view(&r, &live);
        assert_eq!(v["legacy_detected"], true);
        assert_eq!(v["enabled"], true);
        assert_eq!(v["managed"], false);
        assert_eq!(v["paths"].as_array().unwrap().len(), 2);
        assert_eq!(v["allowed_ips"].as_array().unwrap().len(), 0);
        assert!(v["last_pull"].is_null());
    }
}
