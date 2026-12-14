//! HTTP/2 on every TLS server block the panel writes.
//!
//! Until this module the templates wrote `listen <ip>:443 ssl;` and nothing
//! else, so every site was served over HTTP/1.1 even on an nginx built with
//! `--with-http_v2_module` (Ubuntu 24.04's 1.24.0 is). nginx spells HTTP/2 two
//! different ways depending on its version:
//!
//! - before 1.25.1 it is a `listen` parameter: `listen 1.2.3.4:443 ssl http2;`
//!   It belongs to the listening ADDRESS: one block that says it turns it on for
//!   every server on that ip:port, and nginx ORs it across blocks, so a mix is
//!   accepted (unlike `ipv6only=on`, which is a socket option);
//! - from 1.25.1 that parameter is deprecated (`nginx -t` warns) and HTTP/2 is
//!   the per-server directive `http2 on;`.
//!
//! So the form is decided once from `nginx -V` ([`mode`]), and the decision is
//! passed INTO the pure renderers as an [`Http2`] value: they never ask the box.
//! An nginx without the module, or one that cannot be asked, gets
//! [`Http2::Off`] - exactly the output the panel wrote before.
//!
//! Vhosts already on disk do not change by themselves: nothing re-renders a
//! site on upgrade. [`reconcile`] runs at agent start and patches their TLS
//! listens in place, behind the same `nginx -t` / revert-everything gate as the
//! other startup retrofits.

use std::sync::OnceLock;

/// How this nginx turns HTTP/2 on for a TLS server block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Http2 {
    /// No HTTP/2 module, or nginx could not be asked: write nothing.
    Off,
    /// nginx < 1.25.1: the `http2` parameter on each `listen … ssl` line.
    ListenParam,
    /// nginx >= 1.25.1: one `http2 on;` per server block with a TLS listen.
    Directive,
}

impl Http2 {
    /// Decide from the output of `nginx -V` (stdout and stderr together: nginx
    /// prints the version and the configure arguments on stderr). Pure.
    pub fn from_nginx_v(output: &str) -> Self {
        if !output.contains("--with-http_v2_module") {
            return Http2::Off;
        }
        match nginx_version(output) {
            Some(v) if v >= (1, 25, 1) => Http2::Directive,
            Some(_) => Http2::ListenParam,
            None => Http2::Off,
        }
    }

    /// What follows `ssl` on a TLS listen line: ` http2` or nothing.
    pub fn listen_param(self) -> &'static str {
        match self {
            Http2::ListenParam => " http2",
            _ => "",
        }
    }

    /// The line that follows a server block's last TLS listen, or nothing.
    pub fn directive_line(self) -> &'static str {
        match self {
            Http2::Directive => "    http2 on;\n",
            _ => "",
        }
    }
}

/// `(major, minor, patch)` of `nginx version: nginx/1.24.0 (Ubuntu)`. `None`
/// for anything else (openresty, tengine, no nginx at all). Pure.
pub fn nginx_version(output: &str) -> Option<(u32, u32, u32)> {
    let rest = output.split("nginx/").nth(1)?;
    let numbers: Vec<u32> = rest
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .next()
        .unwrap_or_default()
        .split('.')
        .filter_map(|n| n.parse().ok())
        .collect();
    match numbers.as_slice() {
        [major, minor, patch, ..] => Some((*major, *minor, *patch)),
        _ => None,
    }
}

static MODE: OnceLock<Http2> = OnceLock::new();

/// This box's [`Http2`], asked of `nginx -V` once and then cached for the life
/// of the agent. Only a successful probe is cached: an nginx that is not
/// installed yet answers [`Http2::Off`] now and is asked again next time. An
/// nginx upgraded underneath a running agent keeps the old answer until the
/// agent restarts - harmless either way: the listen parameter on a newer nginx
/// is a warning, and the restart's [`reconcile`] converts it.
pub fn mode() -> Http2 {
    if let Some(m) = MODE.get() {
        return *m;
    }
    match crate::safe_cmd::safe_command_sync("nginx").arg("-V").output() {
        Ok(out) if out.status.success() => {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stderr),
                String::from_utf8_lossy(&out.stdout)
            );
            *MODE.get_or_init(|| Http2::from_nginx_v(&text))
        }
        _ => Http2::Off,
    }
}

/// The code part of a line: everything before a `#` that is outside quotes.
fn code_of(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, c) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match (quote, c) {
            (_, '\\') => escaped = true,
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'') => quote = Some(c),
            (None, '#') => return &line[..i],
            _ => {}
        }
    }
    line
}

/// The `{` and `}` of a line's code, quotes skipped, in order.
fn braces_of(code: &str) -> Vec<char> {
    let mut out = Vec::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for c in code.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match (quote, c) {
            (_, '\\') => escaped = true,
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'') => quote = Some(c),
            (None, '{' | '}') => out.push(c),
            _ => {}
        }
    }
    out
}

/// Byte ranges of the whitespace-separated words of `code`, a trailing `;`
/// left out of the last one.
fn words_of(code: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    for (i, c) in code.char_indices() {
        if c.is_whitespace() || c == ';' {
            if let Some(s) = start.take() {
                out.push((s, i));
            }
        } else if start.is_none() {
            start = Some(i);
        }
    }
    if let Some(s) = start {
        out.push((s, code.len()));
    }
    out
}

/// One open `{ … }` while scanning: its keyword, and for an HTTP server block
/// what the scan learned about it.
struct Open {
    keyword: String,
    server: bool,
    last_tls_listen: Option<usize>,
    has_http2_directive: bool,
}

/// Bring a vhost's TLS server blocks to `mode`, and return the new body, or
/// `None` when nothing changes (which is what makes the retrofit idempotent).
/// Pure.
///
/// - [`Http2::ListenParam`]: ` http2` is added straight after `ssl` on every
///   `listen` of an HTTP server block that carries `ssl` and not yet `http2`;
/// - [`Http2::Directive`]: the deprecated `http2` parameter is dropped from TLS
///   listens, and a server block with a TLS listen and no `http2` directive of
///   its own (`on` or an operator's `off`) gets ONE `http2 on;` right after its
///   last TLS listen, at that line's indentation - a second one in the same
///   block would be a duplicate directive;
/// - [`Http2::Off`]: nothing.
///
/// Reads the shape the panel and certbot write: one statement per line.
/// Comments (`# managed by Certbot`, a commented-out listen), `quic` listens,
/// plain `:80` listens, and servers inside `stream {}` or `mail {}` are left as
/// they are; every byte of a line that is not rewritten is kept, line endings
/// included.
pub fn apply(body: &str, mode: Http2) -> Option<String> {
    if mode == Http2::Off {
        return None;
    }
    let mut lines: Vec<String> = body.split_inclusive('\n').map(str::to_string).collect();
    let mut stack: Vec<Open> = Vec::new();
    let mut inserts: Vec<usize> = Vec::new();
    let mut changed = false;

    for idx in 0..lines.len() {
        let line = lines[idx].clone();
        let code = code_of(&line);
        let words = words_of(code);
        let first = words.first().map(|&(s, e)| &code[s..e]).unwrap_or("");
        let in_server = stack.last().is_some_and(|o| o.server);

        if in_server && first == "listen" {
            let args: Vec<(usize, usize)> = words[1..].to_vec();
            let arg = |w: &(usize, usize)| &code[w.0..w.1];
            let ssl = args.iter().find(|w| arg(w) == "ssl").copied();
            let http2 = args.iter().find(|w| arg(w) == "http2").copied();
            let quic = args.iter().any(|w| arg(w) == "quic");
            if let (Some(ssl), false) = (ssl, quic) {
                let rewritten = match (mode, http2) {
                    (Http2::ListenParam, None) => {
                        Some(format!("{} http2{}", &line[..ssl.1], &line[ssl.1..]))
                    }
                    (Http2::Directive, Some(h)) => {
                        // Drop the word and the whitespace before it.
                        let start = line[..h.0].trim_end().len();
                        Some(format!("{}{}", &line[..start], &line[h.1..]))
                    }
                    _ => None,
                };
                if let Some(r) = rewritten {
                    lines[idx] = r;
                    changed = true;
                }
                if let Some(top) = stack.last_mut() {
                    top.last_tls_listen = Some(idx);
                }
            }
        } else if in_server && first == "http2" {
            if let Some(top) = stack.last_mut() {
                top.has_http2_directive = true;
            }
        }

        for brace in braces_of(code) {
            if brace == '{' {
                // The keyword is the first word of the statement the brace
                // opens; on a one-line `if (…) { return …; }` that is `if`.
                let keyword = first.to_string();
                let parent_ok = stack.iter().all(|o| !o.server && o.keyword != "stream" && o.keyword != "mail");
                stack.push(Open {
                    server: keyword == "server" && parent_ok,
                    keyword,
                    last_tls_listen: None,
                    has_http2_directive: false,
                });
            } else if let Some(closed) = stack.pop() {
                if closed.server && mode == Http2::Directive && !closed.has_http2_directive {
                    if let Some(at) = closed.last_tls_listen {
                        inserts.push(at);
                    }
                }
            }
        }
    }

    for at in inserts.iter().rev() {
        let listen = &lines[*at];
        let indent: String = listen.chars().take_while(|c| c.is_whitespace() && *c != '\n').collect();
        let eol = if listen.ends_with("\r\n") { "\r\n" } else { "\n" };
        if !listen.ends_with('\n') {
            lines[*at].push_str(eol);
        }
        lines.insert(at + 1, format!("{indent}http2 on;{eol}"));
        changed = true;
    }

    changed.then(|| lines.concat())
}

/// The vhost files of `dir` this retrofit may patch: regular files named after
/// a domain (sites, and the stub a disabled site leaves behind) plus the
/// panel's own vhost, whose TLS listens certbot and `setup.sh` write. The
/// catch-all is skipped: it lives in `sites_dir()` on the RHEL family and
/// `default_vhost::sync` renders it itself.
fn candidates_in(dir: &std::path::Path, stem_of: fn(&str) -> Option<&str>) -> Vec<std::path::PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        // A symlink is not a vhost the panel wrote, and tmp+rename would
        // replace the link with a file.
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let Some(stem) = stem_of(&name) else { continue };
        if name == crate::services::default_vhost::DEFAULT_VHOST_FILE {
            continue;
        }
        if stem == "dockpanel-panel" || crate::routes::is_valid_domain(stem) {
            out.push(entry.path());
        }
    }
    out.sort();
    out
}

fn live_vhost_stem(name: &str) -> Option<&str> {
    name.strip_suffix(".conf")
}

fn write_atomic(path: &std::path::Path, body: &str) -> bool {
    let tmp = path.with_extension("http2");
    let ok = std::fs::write(&tmp, body).and_then(|_| std::fs::rename(&tmp, path)).is_ok();
    if !ok {
        std::fs::remove_file(&tmp).ok();
    }
    ok
}

/// Startup retrofit: bring the vhosts already on disk to this nginx's
/// [`mode`], so a server that updates the panel serves HTTP/2 without any
/// site being re-saved.
///
/// Same shape as [`crate::services::nginx::reconcile_static_access_logs`]:
/// declines when `nginx -t` already fails (a whole-server check could not tell
/// this change from the existing fault), writes through tmp+rename, then
/// `nginx -t`: pass, one reload; fail, every file put back as it was. The
/// parked bodies of disabled sites (never read by nginx) follow only once the
/// live ones passed, so a re-enabled site comes back like its neighbours.
/// Idempotent: a second run finds nothing to change.
pub async fn reconcile() {
    use crate::services::nginx;

    let mode = mode();
    if mode == Http2::Off {
        return;
    }
    let sites_dir = nginx::sites_dir();
    let live: Vec<(std::path::PathBuf, String, String)> = candidates_in(std::path::Path::new(sites_dir), live_vhost_stem)
        .into_iter()
        .filter_map(|p| {
            let body = std::fs::read_to_string(&p).ok()?;
            let patched = apply(&body, mode)?;
            Some((p, body, patched))
        })
        .collect();

    if !live.is_empty() {
        match nginx::test_config().await {
            Ok(out) if out.success => {}
            _ => {
                tracing::warn!(
                    "Skipping the HTTP/2 update of {} vhost(s): nginx -t already fails",
                    live.len()
                );
                return;
            }
        }
        let mut written: Vec<(std::path::PathBuf, String)> = Vec::new();
        for (path, previous, patched) in &live {
            if write_atomic(path, patched) {
                written.push((path.clone(), previous.clone()));
            } else {
                tracing::warn!("Could not enable HTTP/2 in {}", path.display());
            }
        }
        if written.is_empty() {
            return;
        }
        match nginx::test_config().await {
            Ok(out) if out.success => {
                let names: Vec<String> = written
                    .iter()
                    .map(|(p, _)| p.file_name().unwrap_or_default().to_string_lossy().to_string())
                    .collect();
                tracing::info!(
                    "HTTP/2 enabled ({mode:?}) on {} vhost(s): {}",
                    written.len(),
                    names.join(", ")
                );
                nginx::reload().await.ok();
            }
            other => {
                for (path, previous) in &written {
                    nginx::restore_or_remove(&path.to_string_lossy(), Some(previous));
                }
                let why = match other {
                    Ok(out) => out.stderr,
                    Err(e) => e.to_string(),
                };
                tracing::error!(
                    "nginx -t rejected the HTTP/2 update: all {} file(s) reverted, sites untouched: {}",
                    written.len(),
                    why.trim()
                );
                return;
            }
        }
    }

    // Parked bodies: on Debian in `sites-available`; on the RHEL family the
    // same `conf.d`, distinguished by the suffix.
    let parked_dir = nginx::parked_dir();
    for path in candidates_in(std::path::Path::new(parked_dir), nginx::parked_vhost_domain) {
        let Ok(body) = std::fs::read_to_string(&path) else { continue };
        if let Some(patched) = apply(&body, mode) {
            if !write_atomic(&path, &patched) {
                tracing::warn!("Could not enable HTTP/2 in the parked vhost {}", path.display());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V124: &str = "nginx version: nginx/1.24.0 (Ubuntu)\nbuilt with OpenSSL 3.0.13 30 Jan 2024\n\
        TLS SNI support enabled\nconfigure arguments: --with-cc-opt='-g -O2' --prefix=/usr/share/nginx \
        --with-http_ssl_module --with-http_stub_status_module --with-http_realip_module \
        --with-http_auth_request_module --with-http_v2_module --with-http_dav_module --with-threads\n";
    const V127: &str = "nginx version: nginx/1.27.3\nbuilt by gcc 12.2.0 (Debian 12.2.0-14)\n\
        configure arguments: --prefix=/etc/nginx --with-http_ssl_module --with-http_v2_module --with-http_v3_module\n";

    #[test]
    fn the_form_follows_the_version() {
        assert_eq!(Http2::from_nginx_v(V124), Http2::ListenParam);
        assert_eq!(Http2::from_nginx_v(V127), Http2::Directive);
        let at = |v: &str| Http2::from_nginx_v(&format!("nginx version: nginx/{v}\nconfigure arguments: --with-http_v2_module\n"));
        assert_eq!(at("1.25.0"), Http2::ListenParam);
        assert_eq!(at("1.25.1"), Http2::Directive);
        assert_eq!(at("1.18.0"), Http2::ListenParam);
        assert_eq!(at("1.26.2"), Http2::Directive);
        assert_eq!(at("2.0.0"), Http2::Directive);
    }

    #[test]
    fn no_module_or_no_version_means_nothing_is_written() {
        assert_eq!(Http2::from_nginx_v(&V124.replace("--with-http_v2_module ", "")), Http2::Off);
        assert_eq!(Http2::from_nginx_v("nginx version: openresty/1.21.4.1\nconfigure arguments: --with-http_v2_module\n"), Http2::Off);
        assert_eq!(Http2::from_nginx_v(""), Http2::Off);
        assert_eq!(Http2::Off.listen_param(), "");
        assert_eq!(Http2::Off.directive_line(), "");
    }

    #[test]
    fn version_parsing() {
        assert_eq!(nginx_version(V124), Some((1, 24, 0)));
        assert_eq!(nginx_version("nginx version: nginx/1.19.10"), Some((1, 19, 10)));
        assert_eq!(nginx_version("nginx version: nginx/1.19"), None);
        assert_eq!(nginx_version("command not found"), None);
    }

    /// The shape https.conf renders today: a redirect block, then the TLS block
    /// with two TLS listens and, when HTTPS is not forced, plain listens too.
    const SITE: &str = "map $http_upgrade $connection_upgrade {\n    default upgrade;\n}\n\n\
        server {\n    listen 192.0.2.10:80;\n    listen [::]:80;\n    server_name a.example;\n\n    \
        location / {\n        return 301 https://$host$request_uri;\n    }\n}\n\n\
        # HTTPS server\nserver {\n    listen 192.0.2.10:443 ssl;\n    listen [::]:443 ssl;\n    \
        listen 192.0.2.10:80;\n    server_name a.example;\n    ssl_certificate /etc/ssl/a.pem;\n    \
        return 200 'a # not a comment { nor a block';\n    location / {\n        try_files $uri =404;\n    }\n}\n";

    #[test]
    fn listen_param_form_marks_every_tls_listen_and_nothing_else() {
        let out = apply(SITE, Http2::ListenParam).unwrap();
        assert!(out.contains("    listen 192.0.2.10:443 ssl http2;\n"));
        assert!(out.contains("    listen [::]:443 ssl http2;\n"));
        assert_eq!(out.matches("http2").count(), 2, "{out}");
        assert!(out.contains("    listen 192.0.2.10:80;\n    listen [::]:80;\n"));
        assert!(!out.contains("http2 on;"));
        assert_eq!(apply(&out, Http2::ListenParam), None, "idempotent");
    }

    #[test]
    fn directive_form_adds_one_line_per_tls_block_after_its_last_listen() {
        let out = apply(SITE, Http2::Directive).unwrap();
        assert_eq!(out.matches("http2 on;").count(), 1, "{out}");
        assert!(out.contains("    listen [::]:443 ssl;\n    http2 on;\n    listen 192.0.2.10:80;\n"), "{out}");
        assert!(!out.contains("ssl http2"));
        assert_eq!(apply(&out, Http2::Directive), None, "idempotent");
        // Only the line was added: removing it gives the original back.
        assert_eq!(out.replace("    http2 on;\n", ""), SITE);
    }

    #[test]
    fn off_changes_nothing() {
        assert_eq!(apply(SITE, Http2::Off), None);
    }

    #[test]
    fn a_newer_nginx_converts_the_deprecated_parameter() {
        let v124 = apply(SITE, Http2::ListenParam).unwrap();
        let out = apply(&v124, Http2::Directive).unwrap();
        assert_eq!(out, apply(SITE, Http2::Directive).unwrap());
    }

    /// The panel's own vhost after certbot: comments, `ipv6only=on`, the
    /// redirect block's one-line `if`, a commented-out listen.
    const PANEL: &str = "server {\n    server_name panel.example;\n    root /opt/dockpanel/frontend;\n\n    \
        listen [::]:443 ssl ipv6only=on; # managed by Certbot\n    listen 10.0.0.5:443 ssl; # managed by Certbot\n    \
        # listen 10.0.0.6:443 ssl;\n    ssl_certificate /etc/letsencrypt/live/panel.example/fullchain.pem; # managed by Certbot\n}\n\
        server {\n    if ($host = panel.example) {\n        return 301 https://$host$request_uri;\n    } # managed by Certbot\n\n    \
        listen 10.0.0.5:80;\n    listen [::]:80;\n    server_name panel.example;\n    return 404; # managed by Certbot\n}\n";

    #[test]
    fn certbot_lines_keep_their_comment_and_options() {
        let p = apply(PANEL, Http2::ListenParam).unwrap();
        assert!(p.contains("    listen [::]:443 ssl http2 ipv6only=on; # managed by Certbot\n"), "{p}");
        assert!(p.contains("    listen 10.0.0.5:443 ssl http2; # managed by Certbot\n"), "{p}");
        assert!(p.contains("    # listen 10.0.0.6:443 ssl;\n"), "a comment is not a listen");
        assert_eq!(p.matches("http2").count(), 2);

        let d = apply(PANEL, Http2::Directive).unwrap();
        assert!(d.contains("    listen 10.0.0.5:443 ssl; # managed by Certbot\n    http2 on;\n"), "{d}");
        assert_eq!(d.matches("http2 on;").count(), 1, "{d}");
        assert_eq!(apply(&d, Http2::Directive), None);
    }

    #[test]
    fn an_operator_choice_is_respected() {
        let off = SITE.replace("    server_name a.example;\n    ssl_certificate", "    server_name a.example;\n    http2 off;\n    ssl_certificate");
        assert_eq!(apply(&off, Http2::Directive), None);
    }

    #[test]
    fn quic_stream_and_comments_are_left_alone() {
        let quic = "server {\n    listen 443 quic reuseport;\n    listen 443 ssl;\n}\n";
        let out = apply(quic, Http2::ListenParam).unwrap();
        assert!(out.contains("listen 443 quic reuseport;\n") && out.contains("listen 443 ssl http2;\n"));
        let stream = "stream {\n    server {\n        listen 203.0.113.1:443 ssl;\n    }\n}\n";
        assert_eq!(apply(stream, Http2::ListenParam), None);
        assert_eq!(apply(stream, Http2::Directive), None);
        assert_eq!(apply("# listen 443 ssl;\n", Http2::ListenParam), None);
        // A listen outside any server block is not something nginx would accept
        // either; it is not ours to touch.
        assert_eq!(apply("listen 443 ssl;\n", Http2::ListenParam), None);
    }

    #[test]
    fn two_tls_blocks_each_get_their_own_line() {
        let two = "server {\n    listen 443 ssl;\n    server_name a;\n}\nserver {\n    listen 8443 ssl default_server;\n    server_name b;\n}\n";
        let out = apply(two, Http2::Directive).unwrap();
        assert_eq!(out.matches("http2 on;").count(), 2, "{out}");
        let p = apply(two, Http2::ListenParam).unwrap();
        assert!(p.contains("listen 8443 ssl http2 default_server;\n"), "{p}");
    }

    #[test]
    fn crlf_and_missing_final_newline_survive() {
        let crlf = "server {\r\n    listen 443 ssl;\r\n}\r\n";
        assert_eq!(apply(crlf, Http2::Directive).unwrap(), "server {\r\n    listen 443 ssl;\r\n    http2 on;\r\n}\r\n");
        assert_eq!(apply(crlf, Http2::ListenParam).unwrap(), "server {\r\n    listen 443 ssl http2;\r\n}\r\n");
        let bare = "server {\n    listen 443 ssl;\n}";
        assert_eq!(apply(bare, Http2::ListenParam).unwrap(), "server {\n    listen 443 ssl http2;\n}");
    }

    #[test]
    fn retrofit_candidates() {
        let dir = std::env::temp_dir().join("dockpanel-http2-candidates");
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let (_, parked) = crate::services::nginx::vhost_paths_for("b.example", true);
        let parked = std::path::Path::new(&parked).file_name().unwrap().to_string_lossy().to_string();
        for f in ["a.example.conf", "dockpanel-panel.conf", "dockpanel-default-vhost.conf", "notes.txt", parked.as_str()] {
            std::fs::write(dir.join(f), "x").unwrap();
        }
        let names = |s: fn(&str) -> Option<&str>| -> Vec<String> {
            candidates_in(&dir, s).iter().map(|p| p.file_name().unwrap().to_string_lossy().to_string()).collect()
        };
        assert_eq!(names(live_vhost_stem), ["a.example.conf", "dockpanel-panel.conf"]);
        assert_eq!(names(crate::services::nginx::parked_vhost_domain), [parked.clone()]);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.join("a.example.conf"), dir.join("c.example.conf")).unwrap();
            assert!(!names(live_vhost_stem).contains(&"c.example.conf".to_string()), "a symlink is not ours");
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}
