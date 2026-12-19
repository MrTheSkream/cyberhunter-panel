//! Outbound SMTP relay (smarthost: SMTP2GO, Brevo, Mailjet, SendGrid, SES…)
//! for Postfix - pure text generation; the IO lives in `routes/mail.rs`.
//!
//! # What changes on the host
//!
//! * **master.cf**, managed block: one `smtp` transport, `dp-relay`, carrying
//!   the relay's SASL credentials and mandatory TLS as `-o` overrides. Global
//!   `smtp_sasl_*` / `smtp_tls_*` settings are never touched, so direct
//!   delivery keeps the admin's opportunistic TLS, CA path and session cache.
//! * **main.cf**, managed block: comment records only (scope, host, port) -
//!   what the status route reports and what the mail sync reads back so it
//!   does not undo the routing. No credential is ever written to main.cf
//!   (it is world readable).
//! * `/etc/postfix/dockpanel-relay/` (0700): `sasl_passwd` (0600, the only
//!   place the password lives) and, for the `microsoft` scope, the
//!   recipient `transport` map.
//! * One Postfix parameter, set with `postconf`, depending on the scope.
//!
//! # Routing - why these two mechanisms
//!
//! Postfix picks the delivery transport of a recipient in this order:
//! `transport_maps` (any address class), then, for the *default* class only
//! (domains not local/virtual/relay), `sender_dependent_default_transport_maps`,
//! then `default_transport`. `relayhost` / `sender_dependent_relayhost_maps`
//! only provide a **next hop** to whatever transport was chosen - they never
//! change the transport. That rules `relayhost` out here: the per-domain
//! sending IPs route senders to `dp-ip-*` transports through
//! `sender_dependent_default_transport_maps`; with `relayhost` those
//! transports would reach the relay without SASL (the credentials live on
//! `dp-relay` only) and the relay would refuse them.
//!
//! * **`all`**: `sender_dependent_default_transport_maps = static:dp-relay:[host]:port`.
//!   A `static:` table answers every sender (the null sender of bounces
//!   included), so it shadows the per-IP sender map and `default_transport`
//!   for every off-host recipient, while local and virtual-mailbox domains
//!   keep their own transports (that parameter only applies to the default
//!   address class). A `transport_maps` wildcard (`*`) would have been wrong:
//!   it applies to every address class and would have sent mail for the
//!   hosted mailboxes to the relay. The per-IP map file and `dp-ip-*`
//!   transports stay maintained by the mail sync; it re-references the map
//!   as soon as the relay is removed or narrowed to `microsoft`.
//! * **`microsoft`**: a hash table of Microsoft *consumer* domains, prepended
//!   to `transport_maps` (which wins over the sender-dependent `dp-ip-*`
//!   transports). Every entry carries the explicit next hop - a bare
//!   `dp-relay:` would reset the next hop to the recipient domain. Microsoft
//!   365 business domains (custom domains hosted on Exchange Online) are NOT
//!   covered: their MX is `*.mail.protection.outlook.com` but the routing key
//!   is the recipient domain, which the panel cannot enumerate.
//!
//! The rate-limit copy per transport (see `mail_transports`) also covers
//! `dp-relay`, so relayed mail does not escape the outbound rate limit.

use std::net::IpAddr;

/// master.cf service name of the relay transport.
pub const TRANSPORT: &str = "dp-relay";

/// Root-only directory holding the credentials and the recipient map.
pub const RELAY_DIR: &str = "/etc/postfix/dockpanel-relay";
pub const SASL_PASSWD: &str = "/etc/postfix/dockpanel-relay/sasl_passwd";
pub const RCPT_TRANSPORT_MAP: &str = "/etc/postfix/dockpanel-relay/transport";

/// Markers. Neither begin marker is a prefix of the other, nor of the
/// `mail_transports` markers (blocks are matched on their begin prefix), and
/// none contains `# DockPanel relay` (the legacy relay marker, still
/// stripped on migration) or `# DockPanel rate limit` (the rate-limit route
/// drops every line containing it).
pub const MASTER_BEGIN: &str = "# BEGIN DockPanel SMTP relay transport (generated, do not edit)";
pub const MASTER_END: &str = "# END DockPanel SMTP relay transport";
pub const MAIN_BEGIN: &str = "# BEGIN DockPanel SMTP relay settings (generated, do not edit)";
pub const MAIN_END: &str = "# END DockPanel SMTP relay settings";

/// Microsoft consumer mail domains (Outlook.com family): the ones behind the
/// `S3150` / "part of their network is on our block list" refusals.
/// Unknown or unused ccTLD spellings are harmless (they only route).
pub const MICROSOFT_DOMAINS: &[&str] = &[
    "hotmail.com", "hotmail.fr", "hotmail.be", "hotmail.co.uk", "hotmail.de", "hotmail.it",
    "hotmail.es", "hotmail.nl", "hotmail.ch", "hotmail.ca", "hotmail.se", "hotmail.dk",
    "hotmail.no", "hotmail.fi", "hotmail.gr", "hotmail.com.br", "hotmail.com.ar",
    "hotmail.co.jp", "hotmail.com.au",
    "live.com", "live.fr", "live.be", "live.nl", "live.co.uk", "live.de", "live.it",
    "live.ca", "live.ch", "live.at", "live.ie", "live.se", "live.dk", "live.no",
    "live.com.au", "live.jp",
    "outlook.com", "outlook.fr", "outlook.be", "outlook.de", "outlook.it", "outlook.es",
    "outlook.co.uk", "outlook.nl", "outlook.jp", "outlook.com.br", "outlook.com.au",
    "msn.com", "windowslive.com", "passport.com",
];

/// Which recipients go through the relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Every outbound (off-host) recipient.
    All,
    /// Recipients at [`MICROSOFT_DOMAINS`] only.
    Microsoft,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::All => "all",
            Scope::Microsoft => "microsoft",
        }
    }
    pub fn parse(s: &str) -> Option<Scope> {
        match s.trim() {
            "all" => Some(Scope::All),
            "microsoft" => Some(Scope::Microsoft),
            _ => None,
        }
    }
}

/// The non-secret part of a relay configuration (what main.cf records).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relay {
    pub host: String,
    pub port: u16,
    pub scope: Scope,
}

impl Relay {
    /// `[host]:port` - brackets so Postfix does not do an MX lookup on the
    /// relay name. The same string is the transport next hop and the
    /// `sasl_passwd` lookup key; they must be byte-identical, hence one
    /// function for both.
    pub fn nexthop(&self) -> String {
        format!("[{}]:{}", self.host, self.port)
    }

    /// `dp-relay:[host]:port`.
    pub fn transport_target(&self) -> String {
        format!("{TRANSPORT}:{}", self.nexthop())
    }
}

// ── Validation ──────────────────────────────────────────────────────────

/// A DNS hostname or an IP literal. IPv6 is accepted as a bare address (it is
/// bracketed by [`Relay::nexthop`]); anything else with `:`, `[`, `]`,
/// whitespace or control characters is refused, since it would break the
/// next hop or the `sasl_passwd` line.
pub fn validate_host(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("Relay host required".into());
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    if host.contains(':') {
        return Err("Relay host: invalid IPv6 address".into());
    }
    if host.len() > 253 {
        return Err("Relay host too long".into());
    }
    let h = host.strip_suffix('.').unwrap_or(host);
    let ok = !h.is_empty()
        && h.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    if ok {
        Ok(())
    } else {
        Err("Relay host must be a hostname or an IP address".into())
    }
}

/// Port 1-65535 (the type already caps it at 65535). 465 is refused: it
/// is implicit TLS (`smtp_tls_wrappermode`), while `dp-relay` speaks
/// STARTTLS - every provider offered here also listens on 587 or 2525.
pub fn validate_port(port: u16) -> Result<(), String> {
    match port {
        0 => Err("Relay port must be between 1 and 65535".into()),
        465 => Err("Port 465 (implicit TLS) is not supported: use the provider's STARTTLS port (587 or 2525)".into()),
        _ => Ok(()),
    }
}

/// Username / password: non-empty, at most 512 bytes, no whitespace and no
/// control characters (the `sasl_passwd` line is `key user:pass`). The
/// username may not contain `:` - Postfix splits `user:pass` on the first one.
pub fn validate_credential(what: &str, value: &str, allow_colon: bool) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("Relay {what} required"));
    }
    if value.len() > 512 {
        return Err(format!("Relay {what} too long"));
    }
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("Relay {what} must not contain spaces or control characters"));
    }
    if !allow_colon && value.contains(':') {
        return Err(format!("Relay {what} must not contain ':'"));
    }
    Ok(())
}

pub fn validate(relay: &Relay, username: &str, password: &str) -> Result<(), String> {
    validate_host(&relay.host)?;
    validate_port(relay.port)?;
    validate_credential("username", username, false)?;
    validate_credential("password", password, true)?;
    Ok(())
}

// ── Rendering ───────────────────────────────────────────────────────────

/// Content of [`SASL_PASSWD`]. Holds the password: never log it.
pub fn render_sasl_passwd(relay: &Relay, username: &str, password: &str) -> String {
    format!("{} {username}:{password}\n", relay.nexthop())
}

/// Username recorded in a [`SASL_PASSWD`] file (never the password).
pub fn sasl_username(sasl_passwd: &str) -> Option<String> {
    let line = sasl_passwd.lines().find(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))?;
    let value = line.split_whitespace().nth(1)?;
    let user = value.split(':').next()?;
    (!user.is_empty()).then(|| user.to_string())
}

/// Content of [`RCPT_TRANSPORT_MAP`]: every Microsoft consumer domain to the
/// relay, explicit next hop on each line.
pub fn render_rcpt_transport(relay: &Relay) -> String {
    let target = relay.transport_target();
    MICROSOFT_DOMAINS.iter().map(|d| format!("{d}\t{target}\n")).collect()
}

/// The managed master.cf block declaring [`TRANSPORT`]. It does not depend
/// on the relay host (that is the next hop), only on the credential file.
pub fn render_master_block() -> String {
    format!(
        "{MASTER_BEGIN}\n\
         {TRANSPORT} unix - - n - - smtp\n\
         \x20 -o smtp_sasl_auth_enable=yes\n\
         \x20 -o smtp_sasl_password_maps=hash:{SASL_PASSWD}\n\
         \x20 -o smtp_sasl_security_options=noanonymous\n\
         \x20 -o smtp_sasl_tls_security_options=noanonymous\n\
         \x20 -o smtp_tls_security_level=encrypt\n\
         {MASTER_END}\n"
    )
}

/// True when master.cf declares the relay transport (managed block present).
pub fn transport_declared(master_cf: &str) -> bool {
    let prefix = begin_prefix(MASTER_BEGIN);
    master_cf.lines().any(|l| l.trim_end().starts_with(prefix))
}

const REC_SCOPE: &str = "# scope = ";
const REC_HOST: &str = "# host = ";
const REC_PORT: &str = "# port = ";

/// The managed main.cf block: comment records only (no Postfix parameter, no
/// credential).
pub fn render_main_block(relay: &Relay) -> String {
    format!(
        "{MAIN_BEGIN}\n{REC_SCOPE}{}\n{REC_HOST}{}\n{REC_PORT}{}\n{MAIN_END}\n",
        relay.scope.as_str(),
        relay.host,
        relay.port
    )
}

fn begin_prefix(begin: &str) -> &str {
    begin.split(" (").next().unwrap_or(begin)
}

/// The relay recorded in main.cf's managed block, if any.
pub fn parse_main_block(main_cf: &str) -> Option<Relay> {
    let prefix = begin_prefix(MAIN_BEGIN);
    let (mut scope, mut host, mut port) = (None, None, None);
    let mut inside = false;
    for line in main_cf.lines() {
        let t = line.trim_end();
        if !inside {
            inside = t.starts_with(prefix);
            continue;
        }
        if t == MAIN_END {
            break;
        }
        if let Some(v) = t.strip_prefix(REC_SCOPE) {
            scope = Scope::parse(v);
        } else if let Some(v) = t.strip_prefix(REC_HOST) {
            host = Some(v.trim().to_string());
        } else if let Some(v) = t.strip_prefix(REC_PORT) {
            port = v.trim().parse().ok();
        }
    }
    Some(Relay { host: host.filter(|h| !h.is_empty())?, port: port?, scope: scope? })
}

// ── Postfix parameters ──────────────────────────────────────────────────

/// A `postconf` edit: `Set` → `postconf -e k=v`, `Unset` → `postconf -X k`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParamChange {
    Set(&'static str, String),
    Unset(&'static str),
}

/// The `hash:` table entry this feature adds to `transport_maps`.
pub fn rcpt_table() -> String {
    format!("hash:{RCPT_TRANSPORT_MAP}")
}

/// Elements of a Postfix map list (comma and/or whitespace separated).
fn list_items(value: &str) -> Vec<&str> {
    value.split(|c: char| c == ',' || c.is_whitespace()).filter(|s| !s.is_empty()).collect()
}

/// `list` with `item` first (and only once). Prepended so it wins over any
/// table already there - those only ever carry non-Microsoft domains.
pub fn list_with(list: &str, item: &str) -> String {
    let mut items: Vec<&str> = vec![item];
    items.extend(list_items(list).into_iter().filter(|i| *i != item));
    items.join(", ")
}

/// `list` without `item`; other entries kept in order. Empty when nothing is left.
pub fn list_without(list: &str, item: &str) -> String {
    list_items(list).into_iter().filter(|i| *i != item).collect::<Vec<_>>().join(", ")
}

/// Value of `sender_dependent_default_transport_maps` for the given relay
/// and per-IP map state. `None` = the parameter must be unset.
///
/// One function for both writers (the relay routes and the mail sync's
/// `apply_ip_transports`), so neither undoes the other.
pub fn sender_default_transport_value(relay: Option<&Relay>, sender_map: Option<&str>) -> Option<String> {
    match relay {
        Some(r) if r.scope == Scope::All => Some(format!("static:{}", r.transport_target())),
        _ => sender_map.map(|m| format!("hash:{m}")),
    }
}

/// `postconf` edits that bring main.cf in line with `relay` (`None` = no
/// relay). `transport_maps` / `sender_dependent_default_transport_maps` are
/// the current values (from `main.cf`, outside any block); `sender_map` is
/// the per-IP map path when that map exists on disk. Only parameters whose
/// value changes are returned, so re-applying the same relay is a no-op.
pub fn param_changes(
    relay: Option<&Relay>,
    transport_maps: Option<&str>,
    sender_dependent: Option<&str>,
    sender_map: Option<&str>,
) -> Vec<ParamChange> {
    let mut out = Vec::new();
    let table = rcpt_table();
    let current_tm = transport_maps.unwrap_or("");
    let wanted_tm = match relay {
        Some(r) if r.scope == Scope::Microsoft => list_with(current_tm, &table),
        _ => list_without(current_tm, &table),
    };
    if wanted_tm != list_items(current_tm).join(", ") {
        if wanted_tm.is_empty() {
            out.push(ParamChange::Unset("transport_maps"));
        } else {
            out.push(ParamChange::Set("transport_maps", wanted_tm));
        }
    }

    // The sender-dependent parameter is owned by the per-IP sync once the
    // relay is not `all`; only touch it when it is (or was) ours.
    let was_ours = sender_dependent.is_some_and(|v| v.trim_start().starts_with(&format!("static:{TRANSPORT}:")));
    let is_all = relay.is_some_and(|r| r.scope == Scope::All);
    if is_all || was_ours {
        let wanted = sender_default_transport_value(relay, sender_map);
        if wanted.as_deref() != sender_dependent.map(str::trim).filter(|v| !v.is_empty()) {
            out.push(match wanted {
                Some(v) => ParamChange::Set("sender_dependent_default_transport_maps", v),
                None => ParamChange::Unset("sender_dependent_default_transport_maps"),
            });
        }
    }
    out
}

// ── Legacy configuration (before the managed blocks) ────────────────────

/// Marker line the first relay implementation wrote in main.cf.
pub const LEGACY_MARKER: &str = "# DockPanel relay configuration";
const LEGACY_KEYS: &[&str] = &[
    "relayhost",
    "smtp_sasl_auth_enable",
    "smtp_sasl_password_maps",
    "smtp_sasl_security_options",
    "smtp_tls_security_level",
    "smtp_tls_CAfile",
];

/// Legacy relay host (`[host]:port`) if the old block is present.
pub fn legacy_relayhost(main_cf: &str) -> Option<String> {
    let mut lines = main_cf.lines().skip_while(|l| l.trim_end() != LEGACY_MARKER);
    lines.next()?;
    lines
        .take_while(|l| legacy_key(l).is_some())
        .find(|l| legacy_key(l) == Some("relayhost"))
        .and_then(|l| l.split_once('=').map(|(_, v)| v.trim().to_string()))
        .filter(|v| !v.is_empty())
}

fn legacy_key(line: &str) -> Option<&'static str> {
    let (k, _) = line.split_once('=')?;
    let k = k.trim();
    LEGACY_KEYS.iter().copied().find(|key| *key == k)
}

/// main.cf without the legacy block: the marker line and the contiguous
/// lines right after it that the old code wrote (by key). Nothing else - the
/// admin's own lines are left alone. Returns `None` when there is no legacy
/// block.
pub fn strip_legacy(main_cf: &str) -> Option<String> {
    if !main_cf.lines().any(|l| l.trim_end() == LEGACY_MARKER) {
        return None;
    }
    let mut out: Vec<&str> = Vec::new();
    let mut inside = false;
    for line in main_cf.lines() {
        if line.trim_end() == LEGACY_MARKER {
            inside = true;
            continue;
        }
        if inside && legacy_key(line).is_some() {
            continue;
        }
        inside = false;
        out.push(line);
    }
    while out.last().is_some_and(|l| l.trim().is_empty()) {
        out.pop();
    }
    let mut s = out.join("\n");
    if !s.is_empty() {
        s.push('\n');
    }
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::mail_transports as mt;

    /// Realistic Ubuntu 24.04 main.cf excerpt (the admin TLS lines the first
    /// implementation destroyed are the point of this fixture).
    const MAIN: &str = "smtpd_tls_cert_file=/etc/ssl/certs/ssl-cert-snakeoil.pem\n\
smtp_tls_CApath=/etc/ssl/certs\n\
smtp_tls_security_level=may\n\
smtp_tls_session_cache_database = btree:${data_directory}/smtp_scache\n\
relayhost = \n\
mydestination = localhost\n\
sender_dependent_default_transport_maps = hash:/etc/postfix/sender_transport\n";
    const MASTER: &str = "smtp      inet  n       -       y       -       -       smtpd\nsmtp      unix  -       -       y       -       -       smtp\n";

    fn relay(scope: Scope) -> Relay {
        Relay { host: "mail.smtp2go.com".into(), port: 2525, scope }
    }

    #[test]
    fn nexthop_and_sasl_key_are_identical() {
        let r = relay(Scope::All);
        assert_eq!(r.nexthop(), "[mail.smtp2go.com]:2525");
        let sasl = render_sasl_passwd(&r, "user", "p:a$s");
        assert_eq!(sasl, "[mail.smtp2go.com]:2525 user:p:a$s\n");
        assert!(sasl.starts_with(&format!("{} ", r.nexthop())));
        assert!(render_rcpt_transport(&r).contains(&format!("hotmail.fr\tdp-relay:{}\n", r.nexthop())));
        assert_eq!(sasl_username(&sasl).as_deref(), Some("user"));
        assert_eq!(sasl_username(""), None);
        let v6 = Relay { host: "2001:db8::1".into(), port: 587, scope: Scope::All };
        assert_eq!(v6.nexthop(), "[2001:db8::1]:587");
    }

    #[test]
    fn validation() {
        for ok in ["mail.smtp2go.com", "smtp-relay.brevo.com", "email-smtp.eu-west-1.amazonaws.com", "192.0.2.1", "2001:db8::1", "relay."] {
            assert!(validate_host(ok).is_ok(), "{ok}");
        }
        for bad in ["", "mail smtp2go.com", "[mail.smtp2go.com]", "mail.smtp2go.com:2525", "a\nb", "-x.com", "x..com", "1:2", "a_b.com", "é.com"] {
            assert!(validate_host(bad).is_err(), "{bad:?}");
        }
        assert!(validate_port(0).is_err());
        assert!(validate_port(465).is_err());
        assert!(validate_port(587).is_ok() && validate_port(2525).is_ok());
        assert!(validate_port(1).is_ok() && validate_port(65535).is_ok());
        assert!(validate_credential("username", "apikey", false).is_ok());
        assert!(validate_credential("password", "a:b@c!", true).is_ok());
        for bad in ["", "a b", "a\tb", "a\nb", "a\0b", "a\u{7f}b"] {
            assert!(validate_credential("password", bad, true).is_err(), "{bad:?}");
        }
        assert!(validate_credential("username", "a:b", false).is_err());
        assert!(validate_credential("password", &"x".repeat(513), true).is_err());
        let r = relay(Scope::Microsoft);
        assert!(validate(&r, "u", "p").is_ok());
        assert!(validate(&r, "", "p").is_err());
        assert!(validate(&r, "u", "").is_err());
    }

    #[test]
    fn microsoft_domains() {
        for d in ["hotmail.com", "hotmail.fr", "hotmail.be", "hotmail.co.uk", "live.com", "live.fr", "live.be", "live.nl", "outlook.com", "outlook.fr", "outlook.be", "msn.com", "windowslive.com", "passport.com"] {
            assert!(MICROSOFT_DOMAINS.contains(&d), "{d}");
        }
        let mut sorted = MICROSOFT_DOMAINS.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), MICROSOFT_DOMAINS.len(), "duplicate domain");
        for d in MICROSOFT_DOMAINS {
            assert!(validate_host(d).is_ok() && *d == d.to_ascii_lowercase());
        }
        let map = render_rcpt_transport(&relay(Scope::Microsoft));
        assert_eq!(map.lines().count(), MICROSOFT_DOMAINS.len());
        assert!(map.lines().all(|l| l.ends_with("\tdp-relay:[mail.smtp2go.com]:2525")));
    }

    #[test]
    fn master_block_is_scoped_idempotent_and_removable() {
        let b = render_master_block();
        assert!(b.contains("dp-relay unix - - n - - smtp\n  -o smtp_sasl_auth_enable=yes\n"));
        assert!(b.contains("  -o smtp_sasl_password_maps=hash:/etc/postfix/dockpanel-relay/sasl_passwd\n"));
        assert!(b.contains("  -o smtp_tls_security_level=encrypt\n"));
        assert!(b.contains("  -o smtp_sasl_tls_security_options=noanonymous\n"));
        // Every option line is indented (continuation of the service).
        assert!(b.lines().filter(|l| l.contains("-o ")).all(|l| l.starts_with("  ")));
        let once = mt::replace_block(MASTER, MASTER_BEGIN, MASTER_END, &b);
        assert_eq!(mt::replace_block(&once, MASTER_BEGIN, MASTER_END, &b), once);
        assert!(transport_declared(&once) && !transport_declared(MASTER));
        assert_eq!(mt::replace_block(&once, MASTER_BEGIN, MASTER_END, ""), MASTER);
        // The IP-transport parser does not see our service.
        assert!(mt::parse_master_block(&once).is_empty());
        assert!(mt::transports_in_block(&once).is_empty());
        // Coexists with the IP block, each removable on its own, byte for byte.
        let mut t = mt::Transports::new();
        t.insert("192.0.2.7".parse().unwrap(), None);
        let ip = mt::replace_block(MASTER, mt::MASTER_BEGIN, mt::MASTER_END, &mt::render_master_block(&t));
        let both = mt::replace_block(&ip, MASTER_BEGIN, MASTER_END, &b);
        assert_eq!(mt::replace_block(&both, MASTER_BEGIN, MASTER_END, ""), ip);
        assert_eq!(mt::transports_in_block(&both), vec!["dp-ip-192-0-2-7"]);
    }

    #[test]
    fn main_block_records_round_trip_and_never_hold_secrets() {
        for scope in [Scope::All, Scope::Microsoft] {
            let r = relay(scope);
            let b = render_main_block(&r);
            assert!(b.lines().all(|l| l.starts_with('#')), "comments only: {b}");
            let once = mt::replace_block(MAIN, MAIN_BEGIN, MAIN_END, &b);
            assert_eq!(mt::replace_block(&once, MAIN_BEGIN, MAIN_END, &b), once);
            assert_eq!(parse_main_block(&once), Some(r));
            assert_eq!(mt::replace_block(&once, MAIN_BEGIN, MAIN_END, ""), MAIN);
            // The admin's TLS lines are untouched.
            assert!(once.contains("smtp_tls_CApath=/etc/ssl/certs\nsmtp_tls_security_level=may\n"));
            // Records are comments: never read as parameters.
            assert_eq!(mt::main_cf_value(&once, "relayhost"), None);
        }
        assert_eq!(parse_main_block(MAIN), None);
    }

    #[test]
    fn markers_do_not_collide() {
        for m in [MASTER_BEGIN, MASTER_END, MAIN_BEGIN, MAIN_END] {
            assert!(!m.contains(LEGACY_MARKER) && !m.contains("# DockPanel relay"));
            assert!(!m.contains("# DockPanel rate limit"));
        }
        let prefixes = [begin_prefix(MASTER_BEGIN), begin_prefix(MAIN_BEGIN), begin_prefix(mt::MASTER_BEGIN), begin_prefix(mt::MAIN_BEGIN)];
        for (i, a) in prefixes.iter().enumerate() {
            for (j, b) in prefixes.iter().enumerate() {
                if i != j {
                    assert!(!a.starts_with(b), "{a} / {b}");
                }
            }
        }
    }

    #[test]
    fn rate_limit_copy_covers_the_relay_transport() {
        let main = "smtp_destination_rate_delay = 36s\n";
        let master = mt::replace_block(MASTER, MASTER_BEGIN, MASTER_END, &render_master_block());
        let limited = mt::main_cf_with_limits(main, &master);
        assert!(limited.contains("dp-relay_destination_rate_delay = 36s\n"));
        assert_eq!(mt::main_cf_with_limits(&limited, &master), limited);
        // Relay gone → copy gone, file back to the original.
        assert_eq!(mt::main_cf_with_limits(&limited, MASTER), main);
    }

    #[test]
    fn params_microsoft_scope() {
        let r = relay(Scope::Microsoft);
        let table = rcpt_table();
        // No transport_maps yet → set to our table; sender map untouched.
        assert_eq!(
            param_changes(Some(&r), None, Some("hash:/etc/postfix/sender_transport"), Some("/etc/postfix/sender_transport")),
            vec![ParamChange::Set("transport_maps", table.clone())]
        );
        // Existing admin table kept, ours first.
        assert_eq!(
            param_changes(Some(&r), Some("hash:/etc/postfix/transport"), None, None),
            vec![ParamChange::Set("transport_maps", format!("{table}, hash:/etc/postfix/transport"))]
        );
        // Already applied → nothing to do.
        let applied = format!("{table}, hash:/etc/postfix/transport");
        assert!(param_changes(Some(&r), Some(&applied), None, None).is_empty());
        // Removal gives back the admin's list, or unsets what was only ours.
        assert_eq!(
            param_changes(None, Some(&applied), None, None),
            vec![ParamChange::Set("transport_maps", "hash:/etc/postfix/transport".into())]
        );
        assert_eq!(param_changes(None, Some(&table), None, None), vec![ParamChange::Unset("transport_maps")]);
        // No relay, nothing of ours: nothing at all, even with admin values.
        assert!(param_changes(None, Some("hash:/etc/postfix/transport"), Some("hash:/x"), Some("/x")).is_empty());
        assert!(param_changes(None, None, None, None).is_empty());
    }

    #[test]
    fn params_all_scope_shadows_per_ip_map() {
        let r = relay(Scope::All);
        let st = "/etc/postfix/sender_transport";
        let ours = "static:dp-relay:[mail.smtp2go.com]:2525".to_string();
        assert_eq!(
            param_changes(Some(&r), None, Some("hash:/etc/postfix/sender_transport"), Some(st)),
            vec![ParamChange::Set("sender_dependent_default_transport_maps", ours.clone())]
        );
        assert!(param_changes(Some(&r), None, Some(&ours), Some(st)).is_empty());
        // all → microsoft: per-IP map referenced again, recipient table added.
        let m = relay(Scope::Microsoft);
        assert_eq!(
            param_changes(Some(&m), None, Some(&ours), Some(st)),
            vec![
                ParamChange::Set("transport_maps", rcpt_table()),
                ParamChange::Set("sender_dependent_default_transport_maps", format!("hash:{st}")),
            ]
        );
        // Removal with / without a per-IP map on disk.
        assert_eq!(
            param_changes(None, None, Some(&ours), Some(st)),
            vec![ParamChange::Set("sender_dependent_default_transport_maps", format!("hash:{st}"))]
        );
        assert_eq!(
            param_changes(None, None, Some(&ours), None),
            vec![ParamChange::Unset("sender_dependent_default_transport_maps")]
        );
        // microsoft → all: our recipient table leaves transport_maps.
        assert_eq!(
            param_changes(Some(&r), Some(&rcpt_table()), None, None),
            vec![
                ParamChange::Unset("transport_maps"),
                ParamChange::Set("sender_dependent_default_transport_maps", ours),
            ]
        );
        // The sync's own value follows the relay.
        assert_eq!(sender_default_transport_value(Some(&relay(Scope::Microsoft)), Some(st)), Some(format!("hash:{st}")));
        assert_eq!(sender_default_transport_value(None, None), None);
    }

    #[test]
    fn list_helpers() {
        assert_eq!(list_with("", "hash:a"), "hash:a");
        assert_eq!(list_with("hash:b,hash:a  hash:c", "hash:a"), "hash:a, hash:b, hash:c");
        assert_eq!(list_without("hash:a, hash:b", "hash:a"), "hash:b");
        assert_eq!(list_without("hash:a", "hash:a"), "");
    }

    #[test]
    fn legacy_block_is_detected_and_stripped_without_touching_admin_lines() {
        let legacy = "myhostname = mail.lab\nsmtp_tls_CApath=/etc/ssl/certs\n\n# DockPanel relay configuration\nrelayhost = [smtp.sendgrid.net]:587\nsmtp_sasl_auth_enable = yes\nsmtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd\nsmtp_sasl_security_options = noanonymous\nsmtp_tls_security_level = encrypt\nsmtp_tls_CAfile = /etc/ssl/certs/ca-certificates.crt\n\nsmtpd_tls_security_level = may\n";
        assert_eq!(legacy_relayhost(legacy).as_deref(), Some("[smtp.sendgrid.net]:587"));
        let stripped = strip_legacy(legacy).unwrap();
        assert_eq!(stripped, "myhostname = mail.lab\nsmtp_tls_CApath=/etc/ssl/certs\n\n\nsmtpd_tls_security_level = may\n");
        assert_eq!(legacy_relayhost(&stripped), None);
        assert_eq!(strip_legacy(MAIN), None);
        assert_eq!(legacy_relayhost(MAIN), None);
        // Without the trailing newline the old code left.
        let tail = "a = b\n# DockPanel relay configuration\nrelayhost = [x]:25\nsmtp_tls_CAfile = /c";
        assert_eq!(strip_legacy(tail).as_deref(), Some("a = b\n"));
    }
}
