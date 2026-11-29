//! The Fail2Ban jails the panel writes into `/etc/fail2ban/jail.d/`:
//!
//! - `dockpanel.conf`, the panel login jail ([`render_panel_jail`]), written by
//!   `POST /security/panel-jail/setup`;
//! - `nginx-{domain with '.' -> '-'}.conf`, one per site ([`render_site_jail`]),
//!   written by `put_site` after a successful nginx reload.
//!
//! Two defects made both kinds watch nothing on a stock Ubuntu 24.04:
//!
//! 1. **No `backend` line.** Ubuntu 24.04 ships `backend = systemd` as the
//!    default (`jail.d/defaults-debian.conf`, and many `jail.local` files carry
//!    it too). A jail that inherits the systemd backend reads the journal and
//!    ignores `logpath` entirely, so `fail2ban-client get <jail> logpath`
//!    answered "No file is currently monitored". Every jail here now says
//!    `backend = auto` (pyinotify when installed, else polling - always a file
//!    backend), the same line `services::ftp` already writes for vsftpd.
//! 2. **Wrong log file.**
//!    - The panel vhost (`dockpanel-panel.conf`, written by `setup.sh`) has no
//!      `access_log` line, so its `/api/` requests go to nginx's default access
//!      log (`/var/log/nginx/access.log` on Debian and RHEL). The old
//!      `*.access.log` glob only matched the per-site logs, never that file.
//!      The site logs are deliberately not watched any more: a customer app
//!      answering 401 on its own `POST /api/auth/login` would otherwise get its
//!      visitors banned from the whole server.
//!    - `nginx-http-auth` matches nginx *error-log* lines (`user "x" was not
//!      found in ...`, `password mismatch`), never access-log lines, so a site
//!      jail pointed at `{domain}.access.log` could not match anything. It now
//!      reads `{domain}.error.log`, which every site template writes.
//!
//! A jail whose `logpath` resolves to no file makes `fail2ban-client -t` fail
//! and stops the whole service from (re)loading - sshd protection included - so
//! every write here creates the log file first ([`ensure_log_file`]).
//!
//! Jails on disk are migrated at agent start ([`reconcile`]): nothing else
//! re-renders them, and a panel update must fix the servers it lands on.

use crate::safe_cmd::safe_command;
use std::path::Path;
use std::time::Duration;

pub const JAIL_DIR: &str = "/etc/fail2ban/jail.d";
pub const PANEL_JAIL_FILE: &str = "/etc/fail2ban/jail.d/dockpanel.conf";
pub const PANEL_FILTER_FILE: &str = "/etc/fail2ban/filter.d/dockpanel.conf";
pub const PANEL_JAIL_NAME: &str = "dockpanel";
/// nginx's default `access_log` on every distro the installer supports.
pub const DEFAULT_ACCESS_LOG: &str = "/var/log/nginx/access.log";
const NGINX_CONF: &str = "/etc/nginx/nginx.conf";

/// Failed panel logins: the backend answers 401 on `POST /api/auth/login`.
pub const PANEL_FILTER: &str = r#"[Definition]
failregex = ^<HOST> .* "POST /api/auth/login HTTP/.*" 401
ignoreregex =
"#;

/// Jail name for a site. Collapses '.' to '-', which is not injective - see
/// `services::ownership::fail2ban_jail`, which callers must consult.
pub fn site_jail_name(domain: &str) -> String {
    format!("nginx-{}", domain.replace('.', "-"))
}

pub fn site_jail_path(domain: &str) -> String {
    format!("{JAIL_DIR}/{}.conf", site_jail_name(domain))
}

/// The error log every site template writes (`error_log` line of
/// `templates/nginx/*.conf`), which is where nginx reports basic-auth failures.
pub fn site_error_log(domain: &str) -> String {
    format!("/var/log/nginx/{domain}.error.log")
}

/// The per-site jail: password-protection (basic auth) brute force.
pub fn render_site_jail(domain: &str) -> String {
    format!(
        "[{}]\n\
         enabled = true\n\
         backend = auto\n\
         port = http,https\n\
         filter = nginx-http-auth\n\
         logpath = {}\n\
         maxretry = 10\n\
         findtime = 300\n\
         bantime = 3600\n",
        site_jail_name(domain),
        site_error_log(domain),
    )
}

/// The exact text `put_site` wrote before this fix (and what a rename of such a
/// file produced). Only a file equal to it is migrated: a hand-edited jail is
/// the operator's and is left alone.
fn legacy_site_jail(domain: &str) -> String {
    format!(
        "[{}]\n\
         enabled = true\n\
         port = http,https\n\
         filter = nginx-http-auth\n\
         logpath = /var/log/nginx/{domain}.access.log\n\
         maxretry = 10\n\
         findtime = 300\n\
         bantime = 3600\n",
        site_jail_name(domain),
    )
}

/// The new text for a site jail file still in the legacy shape, else `None`.
/// The domain is recovered from the file's own `logpath` line - the file name
/// cannot give it back, since '.' and '-' both became '-'.
pub fn migrate_site_jail(content: &str) -> Option<String> {
    let domain = content.lines().find_map(|l| {
        l.trim()
            .strip_prefix("logpath = /var/log/nginx/")?
            .strip_suffix(".access.log")
            .map(str::to_string)
    })?;
    if domain.is_empty() || domain.contains(['/', ' ', '\t']) {
        return None;
    }
    (content == legacy_site_jail(&domain)).then(|| render_site_jail(&domain))
}

/// The panel login jail. `logpath` is the log the panel vhost writes to.
/// A single path on one line: fail2ban refuses the whole jail when a listed
/// file is missing and nothing else matches.
pub fn render_panel_jail(logpath: &str) -> String {
    format!(
        "[{PANEL_JAIL_NAME}]\n\
         enabled = true\n\
         backend = auto\n\
         filter = dockpanel\n\
         port = http,https\n\
         logpath = {logpath}\n\
         maxretry = 5\n\
         findtime = 600\n\
         bantime = 3600\n"
    )
}

/// The `http`-level `access_log` path of an nginx.conf, if it names a plain
/// file. The panel vhost sets none of its own, so it inherits this one.
/// Only unindented-or-singly-nested, uncommented lines count; `off`, `syslog:`
/// targets and paths with variables are not something fail2ban can read.
pub fn nginx_default_access_log(nginx_conf: &str) -> Option<String> {
    let mut depth = 0usize;
    for raw in nginx_conf.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if depth <= 1 {
            if let Some(rest) = line.strip_prefix("access_log") {
                let path = rest
                    .trim_start()
                    .split([' ', '\t', ';'])
                    .next()
                    .unwrap_or("");
                if rest.starts_with([' ', '\t']) && path.starts_with('/') && !path.contains('$') {
                    return Some(path.to_string());
                }
            }
        }
        depth += line.matches('{').count();
        depth = depth.saturating_sub(line.matches('}').count());
    }
    None
}

/// The log the panel's `/api/` requests are written to.
pub fn panel_access_log() -> String {
    std::fs::read_to_string(NGINX_CONF)
        .ok()
        .and_then(|c| nginx_default_access_log(&c))
        .unwrap_or_else(|| DEFAULT_ACCESS_LOG.to_string())
}

/// fail2ban refuses a jail whose log does not exist (and with it the whole
/// configuration), so create it empty first. nginx appends to it as usual.
pub fn ensure_log_file(path: &str) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o640)
        .open(path)
        .map(|_| ())
}

/// Write the panel login jail and its filter. The caller (re)loads fail2ban.
pub async fn write_panel_jail() -> Result<(), String> {
    let logpath = panel_access_log();
    ensure_log_file(&logpath).map_err(|e| format!("Cannot create {logpath}: {e}"))?;
    crate::services::apache::write_file(PANEL_FILTER_FILE, PANEL_FILTER).await?;
    crate::services::apache::write_file(PANEL_JAIL_FILE, &render_panel_jail(&logpath)).await
}

/// Is the panel jail loaded AND reading a file? `fail2ban-client get <jail>
/// logpath` fails when the jail is not loaded and says "No file is currently
/// monitored" when it inherited a journal backend - both are "not active".
pub async fn panel_jail_active() -> bool {
    if !Path::new(PANEL_JAIL_FILE).exists() {
        return false;
    }
    match tokio::time::timeout(
        Duration::from_secs(10),
        safe_command("fail2ban-client").args(["get", PANEL_JAIL_NAME, "logpath"]).output(),
    )
    .await
    {
        Ok(Ok(o)) if o.status.success() => {
            !String::from_utf8_lossy(&o.stdout).contains("No file is currently monitored")
        }
        _ => false,
    }
}

/// Agent start: bring the jails already on disk to the current rendering.
///
/// - `dockpanel.conf` is re-rendered when it exists (the operator turned it
///   on) and differs. `dockpanel.local` is the operator's and is never read or
///   written - fail2ban applies it on top either way.
/// - A site jail is rewritten only when it is exactly what `put_site` used to
///   write ([`migrate_site_jail`]).
///
/// No-op without `/etc/fail2ban/jail.d`; one `fail2ban-client reload`, and only
/// when something changed. Idempotent.
pub async fn reconcile() {
    if !Path::new(JAIL_DIR).is_dir() {
        return;
    }
    let mut changed = 0usize;

    if let Ok(current) = std::fs::read_to_string(PANEL_JAIL_FILE) {
        let logpath = panel_access_log();
        let wanted = render_panel_jail(&logpath);
        if current != wanted {
            match ensure_log_file(&logpath) {
                Err(e) => tracing::warn!("Fail2Ban: not updating {PANEL_JAIL_FILE}: cannot create {logpath}: {e}"),
                Ok(()) => match write_panel_jail().await {
                    Ok(()) => changed += 1,
                    Err(e) => tracing::warn!("Fail2Ban: could not update {PANEL_JAIL_FILE}: {e}"),
                },
            }
        }
    }

    let Ok(entries) = std::fs::read_dir(JAIL_DIR) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
        if !(name.starts_with("nginx-") && name.ends_with(".conf")) {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&path) else { continue };
        let Some(updated) = migrate_site_jail(&content) else { continue };
        let Some(logpath) = updated
            .lines()
            .find_map(|l| l.strip_prefix("logpath = "))
            .map(str::to_string)
        else {
            continue;
        };
        if let Err(e) = ensure_log_file(&logpath) {
            tracing::warn!("Fail2Ban: not migrating {name}: cannot create {logpath}: {e}");
            continue;
        }
        let path_str = path.to_string_lossy();
        match crate::services::apache::write_file(&path_str, &updated).await {
            Ok(()) => changed += 1,
            Err(e) => tracing::warn!("Fail2Ban: could not migrate {name}: {e}"),
        }
    }

    if changed == 0 {
        return;
    }
    tracing::info!("Fail2Ban: {changed} panel jail file(s) updated to a file backend and the right log");
    match tokio::time::timeout(
        Duration::from_secs(60),
        safe_command("fail2ban-client").arg("reload").output(),
    )
    .await
    {
        Ok(Ok(o)) if o.status.success() => {}
        Ok(Ok(o)) => tracing::warn!(
            "Fail2Ban: reload after the jail migration failed: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        ),
        // Not installed, or not running: the files are read at its next start.
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_site_jail_uses_a_file_backend_and_the_error_log() {
        let j = render_site_jail("a.b.com");
        assert!(j.starts_with("[nginx-a-b-com]\n"));
        assert!(j.contains("\nbackend = auto\n"));
        assert!(j.contains("\nfilter = nginx-http-auth\n"));
        assert!(j.contains("\nlogpath = /var/log/nginx/a.b.com.error.log\n"));
        assert!(!j.contains("access.log"), "nginx-http-auth never matches an access-log line");
        assert_eq!(site_jail_path("a.b.com"), "/etc/fail2ban/jail.d/nginx-a-b-com.conf");
    }

    #[test]
    fn the_panel_jail_uses_a_file_backend_and_the_default_access_log() {
        let j = render_panel_jail(DEFAULT_ACCESS_LOG);
        assert!(j.starts_with("[dockpanel]\n"));
        assert!(j.contains("\nbackend = auto\n"));
        assert!(j.contains("\nfilter = dockpanel\n"));
        assert!(j.contains("\nlogpath = /var/log/nginx/access.log\n"));
        assert!(!j.contains("*.access.log"), "tenant site logs must not feed the panel jail");
        assert_eq!(j.matches("logpath").count(), 1);
    }

    #[test]
    fn a_legacy_site_jail_is_migrated_to_the_current_rendering() {
        let legacy = "[nginx-cyberhunter-fr]\nenabled = true\nport = http,https\nfilter = nginx-http-auth\n\
                      logpath = /var/log/nginx/cyberhunter.fr.access.log\nmaxretry = 10\nfindtime = 300\nbantime = 3600\n";
        assert_eq!(migrate_site_jail(legacy), Some(render_site_jail("cyberhunter.fr")));
        // Idempotent: the current rendering is not migrated again.
        assert_eq!(migrate_site_jail(&render_site_jail("cyberhunter.fr")), None);
    }

    #[test]
    fn a_hand_edited_or_foreign_jail_is_left_alone() {
        let edited = legacy_site_jail("a.tld").replace("maxretry = 10", "maxretry = 3");
        assert_eq!(migrate_site_jail(&edited), None);
        let with_backend = legacy_site_jail("a.tld").replace("enabled = true\n", "enabled = true\nbackend = polling\n");
        assert_eq!(migrate_site_jail(&with_backend), None);
        assert_eq!(migrate_site_jail("[sshd]\nenabled = true\n"), None);
        // A header that does not match the logpath's domain is not ours.
        let mismatched = legacy_site_jail("a.tld").replace("[nginx-a-tld]", "[nginx-b-tld]");
        assert_eq!(migrate_site_jail(&mismatched), None);
    }

    #[test]
    fn the_default_access_log_is_read_from_the_http_block() {
        let debian = "user www-data;\nhttp {\n\t##\n\t# Logging Settings\n\t##\n\n\taccess_log /var/log/nginx/access.log;\n\terror_log /var/log/nginx/error.log;\n\tinclude /etc/nginx/sites-enabled/*;\n}\n";
        assert_eq!(nginx_default_access_log(debian).as_deref(), Some("/var/log/nginx/access.log"));
        let rhel = "http {\n    log_format  main  '$remote_addr';\n    access_log  /var/log/nginx/access.log  main;\n    server {\n        access_log /srv/other.log;\n    }\n}\n";
        assert_eq!(nginx_default_access_log(rhel).as_deref(), Some("/var/log/nginx/access.log"));
        let custom = "http {\n    # access_log /commented.log;\n    access_log /data/logs/nginx.log combined buffer=32k;\n}\n";
        assert_eq!(nginx_default_access_log(custom).as_deref(), Some("/data/logs/nginx.log"));
        // Nothing usable: the caller falls back to DEFAULT_ACCESS_LOG.
        assert_eq!(nginx_default_access_log("http {\n    access_log off;\n}\n"), None);
        assert_eq!(nginx_default_access_log("http {\n    access_log syslog:server=x;\n}\n"), None);
        assert_eq!(nginx_default_access_log("http {\n    server {\n        access_log /srv/x.log;\n    }\n}\n"), None);
        assert_eq!(nginx_default_access_log("http {\n    access_log_format x;\n}\n"), None);
    }

    #[test]
    fn the_panel_filter_matches_failed_logins_only() {
        assert!(PANEL_FILTER.contains(r#"failregex = ^<HOST> .* "POST /api/auth/login HTTP/.*" 401"#));
    }
}
