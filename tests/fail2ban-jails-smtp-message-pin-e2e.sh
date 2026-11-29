#!/usr/bin/env bash
# Regression pins for the Fail2Ban jails the panel writes, and for the SMTP
# test's "not configured" message. Found on a live Ubuntu 24.04 server.
#
#   J1-J4  PER-SITE JAILS WATCHED NOTHING. `put_site` wrote
#          `jail.d/nginx-{domain}.conf` with no `backend` line, so on a
#          fail2ban whose default backend is systemd (Ubuntu 24.04's stock
#          default) the jail read the journal and ignored `logpath`:
#          `fail2ban-client get <jail> logpath` said "No file is currently
#          monitored". It also pointed `nginx-http-auth` - a filter for nginx
#          ERROR-log lines (`user "x" was not found`, `password mismatch`) - at
#          the site's ACCESS log, where it can never match.
#   J5-J7  THE PANEL LOGIN JAIL HAD BOTH FAULTS. No `backend`, and
#          `logpath = /var/log/nginx/*.access.log`, while the panel vhost has no
#          `access_log` of its own and logs `/api/auth/login` to nginx's default
#          `/var/log/nginx/access.log`. Its status endpoint only checked that
#          the file existed, so the UI said "active" for a jail doing nothing.
#   J8-J10 NOTHING RE-RENDERS A JAIL ON UPDATE, so the agent migrates the ones
#          on disk at start - only when fail2ban is there, only exact legacy
#          site files, one reload only when something changed.
#   J11    A jail whose log does not exist makes fail2ban refuse its whole
#          configuration (sshd included), so the log is created before a jail
#          that reads it is written.
#   J12    CONTROL (green before and after): the non-injective jail name is
#          still checked through `ownership::fail2ban_jail` on every path.
#   J13    That check accepts the new error-log logpath AND the legacy one, or
#          new jails would read as another site's and legacy ones would strand.
#   S1-S4  THE SMTP TEST SAID "SMTP not configured - save SMTP settings first"
#          when only the From address was blank and host, username and password
#          were saved. It now names each missing field; the form refuses a
#          half-filled save with the same list.
#
# POLARITY: J1-J11, J13 and S1-S4 are RED at 3.1.0-rc.9 (1d114ef) and green
# here; J12 is a control, green at both.
#
# Pure source analysis: no box, no network, no build.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }
# Boolean grep that reads all input (no SIGPIPE race under pipefail).
qgrep() { grep -c "$@" >/dev/null; }

# Strip comments before asking a question about CODE (#149).
code() {
  [ -f "$1" ] || return 0
  perl -0777 -pe '
    s{^[ \t]*/\*.*?\*/[ \t]*$}{}gms;
    s{^\s*//.*$}{}gm;
    s{^\s*///.*$}{}gm;
  ' "$1"
}
# The body of a Rust fn, from its signature to the first line that is a lone `}`.
fn_body() { code "$1" | perl -0777 -ne "print \$1 if /(fn $2\\b.*?\\n\\}\\n)/s"; }

AG=panel/agent/src
BE=panel/backend/src
FE=panel/frontend/src
JM="$AG/services/fail2ban_jails.rs"
NG="$AG/routes/nginx.rs"
SEC="$AG/services/security.rs"
OWN="$AG/services/ownership.rs"
MAIN="$AG/main.rs"
SET="$BE/routes/settings.rs"
EM="$BE/services/email.rs"
STSX="$FE/pages/Settings.tsx"
for f in "$NG" "$SEC" "$OWN" "$MAIN" "$SET" "$EM" "$STSX"; do
  [ -f "$f" ] || { echo "missing $f - refusing to report a clean sweep"; exit 1; }
done

echo ""
echo "── fail2ban jails + SMTP message pins ──"

SITE=$(fn_body "$JM" render_site_jail)
PANEL=$(fn_body "$JM" render_panel_jail)

# J1. The site jail names a file backend.
if [ -z "$SITE" ]; then
  bad "J1 no render_site_jail in $JM - the site jail has no single renderer"
elif printf '%s' "$SITE" | qgrep -E 'backend = (auto|polling|pyinotify)'; then
  ok "J1 the site jail sets a file backend, so a systemd default cannot make it ignore logpath"
else
  bad "J1 the site jail inherits the default backend - on Ubuntu 24.04 that is systemd, which monitors no file"
fi

# J2. nginx-http-auth reads the error log, not the access log.
if printf '%s' "$SITE" | qgrep 'filter = nginx-http-auth' \
   && printf '%s' "$SITE" | qgrep 'logpath = ' \
   && ! printf '%s' "$SITE" | qgrep 'access\.log' \
   && fn_body "$JM" site_error_log | qgrep -F '.error.log'; then
  ok "J2 the site jail points nginx-http-auth at the site's error log, where basic-auth failures are written"
else
  bad "J2 the site jail does not read {domain}.error.log with nginx-http-auth - the filter cannot match an access log"
fi

# J3. put_site no longer renders its own jail text.
if code "$NG" | qgrep -F 'logpath = /var/log/nginx/{domain}.access.log'; then
  bad "J3 routes/nginx.rs still writes an inline access-log jail"
elif code "$NG" | qgrep 'fail2ban_jails::render_site_jail('; then
  ok "J3 put_site writes the jail from the shared renderer"
else
  bad "J3 put_site does not use fail2ban_jails::render_site_jail"
fi

# J4. Same renderer for the migration target: reconcile writes migrate_site_jail's output.
if fn_body "$JM" migrate_site_jail | qgrep 'render_site_jail(' \
   && fn_body "$JM" reconcile | qgrep 'migrate_site_jail('; then
  ok "J4 jails already on disk are migrated to the same rendering a new site gets"
else
  bad "J4 the startup migration does not produce render_site_jail's text"
fi

# J5. Panel jail: file backend.
if [ -z "$PANEL" ]; then
  bad "J5 no render_panel_jail in $JM"
elif printf '%s' "$PANEL" | qgrep -E 'backend = (auto|polling|pyinotify)'; then
  ok "J5 the panel login jail sets a file backend"
else
  bad "J5 the panel login jail inherits the default backend"
fi

# J6. Panel jail: the default access log, not the tenant-site glob.
if printf '%s' "$PANEL" | qgrep -F '*.access.log' || fn_body "$SEC" setup_panel_jail | qgrep -F '*.access.log'; then
  bad "J6 the panel jail still globs *.access.log - it misses the panel's own log and feeds tenant 401s"
elif code "$JM" | qgrep -F '"/var/log/nginx/access.log"' \
     && fn_body "$SEC" setup_panel_jail | qgrep 'write_panel_jail('; then
  ok "J6 the panel jail reads the log the panel vhost writes (nginx's default access log)"
else
  bad "J6 setup_panel_jail does not write the jail for /var/log/nginx/access.log"
fi

# J7. Status reflects the loaded jail, not a file on disk.
STATUS=$(fn_body "$SEC" panel_jail_status)
if printf '%s' "$STATUS" | qgrep -F 'Path::new("/etc/fail2ban/jail.d/dockpanel.conf").exists()'; then
  bad "J7 panel_jail_status still answers 'active' from the file's existence alone"
elif printf '%s' "$STATUS" | qgrep 'panel_jail_active' \
     && fn_body "$JM" panel_jail_active | qgrep -F 'No file is currently monitored'; then
  ok "J7 the panel jail is reported active only when loaded and monitoring a file"
else
  bad "J7 panel_jail_status does not ask fail2ban whether the jail monitors a file"
fi

# J8. The agent migrates at start.
if code "$MAIN" | qgrep 'fail2ban_jails::reconcile()'; then
  ok "J8 agent start migrates the jails on disk, so updating the panel fixes existing servers"
else
  bad "J8 nothing re-renders jails on update - existing servers keep jails that monitor nothing"
fi

# J9. No-op without fail2ban; reload only when something changed.
REC=$(fn_body "$JM" reconcile)
if printf '%s' "$REC" | qgrep -F 'Path::new(JAIL_DIR).is_dir()' \
   && printf '%s' "$REC" | qgrep -E 'if changed == 0'; then
  ok "J9 the migration is a no-op without fail2ban and reloads only when a file changed"
else
  bad "J9 the migration runs without fail2ban or reloads unconditionally"
fi

# J10. Only exact legacy site files are rewritten (hand edits are the operator's).
if fn_body "$JM" migrate_site_jail | qgrep -F 'content == legacy_site_jail('; then
  ok "J10 only a site jail exactly as the panel wrote it is migrated"
else
  bad "J10 the migration rewrites site jails it did not write verbatim"
fi

# J11. The log exists before a jail reading it is written.
if code "$NG" | qgrep 'fail2ban_jails::ensure_log_file(' \
   && fn_body "$JM" write_panel_jail | qgrep 'ensure_log_file(' \
   && printf '%s' "$REC" | qgrep 'ensure_log_file('; then
  ok "J11 every jail write creates its log first - a missing log stops fail2ban loading at all"
else
  bad "J11 a jail can be written before its log exists, which makes fail2ban refuse its whole config"
fi

# J12 (control). The collision check stays on every site-jail write path.
if [ "$(code "$NG" | grep -c 'ownership::fail2ban_jail(')" -ge 3 ]; then
  ok "J12 create, delete and rename still ask who owns the jail file"
else
  bad "J12 a site-jail path lost its ownership::fail2ban_jail check"
fi

# J13. Ownership accepts both logpath forms.
OWNF=$(fn_body "$OWN" fail2ban_jail)
if printf '%s' "$OWNF" | qgrep 'site_error_log(domain)' \
   && printf '%s' "$OWNF" | qgrep -F '{domain}.access.log'; then
  ok "J13 a jail is recognised by its site through the new and the legacy logpath"
else
  bad "J13 ownership::fail2ban_jail recognises only one logpath form - the other jails become undeletable"
fi

# S1. The vague message is gone from the test route.
TE=$(fn_body "$SET" test_email)
if [ -z "$TE" ]; then
  bad "S1 could not extract test_email - the arm has no subject"
elif printf '%s' "$TE" | qgrep -F 'SMTP not configured - save SMTP settings first'; then
  bad "S1 the SMTP test still answers 'not configured' whatever is actually missing"
else
  ok "S1 the SMTP test no longer says 'not configured' for a partly saved configuration"
fi

# S2. It names the missing fields, from the shared helper, with a 400.
if printf '%s' "$TE" | qgrep 'smtp_missing_fields(' \
   && printf '%s' "$TE" | qgrep 'smtp_missing_message(' \
   && printf '%s' "$TE" | qgrep 'StatusCode::BAD_REQUEST, &msg'; then
  ok "S2 the SMTP test refuses with 400 naming each missing field"
else
  bad "S2 the SMTP test does not name the missing fields"
fi

# S3. The helper requires what msmtp needs: host, username, password, from.
REQ=$(code "$EM" | perl -0777 -ne 'print $1 if /(SMTP_REQUIRED.*?\];)/s')
if [ -n "$REQ" ] && for k in smtp_host smtp_username smtp_password smtp_from; do
     printf '%s' "$REQ" | qgrep "\"$k\"" || exit 1; done; then
  ok "S3 host, username, password and From address are each checked"
else
  bad "S3 SMTP_REQUIRED does not list host, username, password and from"
fi

# S4. The form refuses a half-filled save with the same list.
SAVE=$(perl -0777 -ne 'print $1 if /(const saveSMTP = async \(\) => \{.*?api\.put)/s' "$STSX")
if printf '%s' "$SAVE" | qgrep 'smtpMissing()' && qgrep -F '["From Address", smtpFrom]' "$STSX"; then
  ok "S4 the SMTP form names missing fields before saving, From Address included"
else
  bad "S4 the SMTP form saves without checking the required fields"
fi

echo ""
echo "  $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
