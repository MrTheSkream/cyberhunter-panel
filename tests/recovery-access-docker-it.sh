#!/usr/bin/env bash
# Integration test for "Accès de récupération" (pull access for an external NAS).
#
# NOT a pure source pin: needs Docker (privileged container). It builds the agent's
# test binary, makes it dump the PRODUCTION artifacts (sshd drop-in, sudoers,
# forced-command shell, bwrap wrapper, wrapper config, authorized_keys, the root
# install script, a chpasswd -e line hashed by the agent's own code), then in an
# ubuntu:24.04 container with openssh-server + bubblewrap + rsync:
#
#   1. installs the hand-made legacy setup (the exact nas-pull files) and pulls
#      through it;
#   2. ADOPTS it with the agent's install script: legacy files gone, exactly one
#      Match block, /etc/shadow untouched, sshd -t clean, sshd -T read-back;
#   3. proves the IP restriction with REAL logins: password and key pulls from an
#      allowed source address succeed, the same from another address fail;
#   4. pulls with rsync through the wrapper, refuses push/shell/escape attempts;
#   5. rollback: a drop-in sshd refuses (exit 11) and a competing earlier Match
#      block (exit 12) both leave the previous files byte-identical;
#   6. key-only mode, open (no IP list) mode, the agent-hashed password, disable.
#
# What this does NOT exercise: the agent process itself (systemd-run/PID1 escape,
# the sandbox, systemctl reload - sshd is HUPed directly here) and journald
# (no syslog socket in the container, so the "commande:" journal lines and the
# last-pull parsing are covered by unit tests only).
#
# Usage: bash tests/recovery-access-docker-it.sh   (from the repo root)
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd -W 2>/dev/null || pwd)
export MSYS_NO_PATHCONV=1
IMG=chp-recovery-it
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
OUT_HOST=$(cd "$OUT" && (pwd -W 2>/dev/null || pwd))

echo "── build the agent test binary ──"
docker run --rm -v "$ROOT:/w" -v chp-cargo:/usr/local/cargo/registry -v chp-target-agent:/w/panel/agent/target \
  -v "$OUT_HOST:/out" rust:1-bookworm bash -c '
    set -e; cd /w/panel/agent
    bin=$(cargo test --no-run 2>&1 | sed -n "s/.*Executable unittests src\/main.rs (\(.*\))/\1/p" | head -1)
    cp "$bin" /out/agent-tests'

echo "── build the test image ──"
docker build -q -t "$IMG" - >/dev/null <<'EOF'
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server openssh-client bubblewrap rsync sudo sshpass iproute2 ca-certificates \
 && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd && ssh-keygen -A
EOF

cp panel/agent/src/services/testdata/recovery_legacy/* "$OUT/"

cat > "$OUT/it.sh" <<'EOS'
#!/bin/bash
set -uo pipefail
PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); echo "  ✓ $1"; }
bad() { FAIL=$((FAIL+1)); echo "  ✗ $1"; }
check() { local d=$1; shift; if "$@" >/tmp/check.log 2>&1; then ok "$d"; else bad "$d"; sed 's/^/      /' /tmp/check.log | tail -5; fi; }
refute() { local d=$1; shift; if "$@" >/tmp/check.log 2>&1; then bad "$d (unexpectedly succeeded)"; sed 's/^/      /' /tmp/check.log | tail -5; else ok "$d"; fi; }

U=nas-pull
LEGACY_PW='legacy-password-123'
SSHO="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5"
pw_pull() {  # src-addr password dest
  rm -rf "$3"; mkdir -p "$3"
  sshpass -p "$2" rsync -a -e "ssh $SSHO -o PubkeyAuthentication=no -o PreferredAuthentications=password -o BindAddress=$1" "$U@127.0.0.1:/data/" "$3/"
}
key_pull() { # src-addr dest
  rm -rf "$2"; mkdir -p "$2"
  rsync -a -e "ssh $SSHO -i /root/k -o PasswordAuthentication=no -o BatchMode=yes -o BindAddress=$1" "$U@127.0.0.1:/data/" "$2/"
}
dump() { # env... ; writes /stage
  rm -rf /stage; mkdir -p /stage
  env RA_DUMP_DIR=/stage RA_USER=$U RA_PATHS="data:/var/backups/dockpanel,projects:/home/bastien/projects,apps:/home/bastien/apps" "$@" \
    /out/agent-tests --ignored --exact services::recovery_access::tests::dump_artifacts_for_integration >/tmp/dump.log 2>&1 \
    || { cat /tmp/dump.log; exit 1; }
}
apply() { sh /stage/apply.sh /stage "$@"; }
hup() { kill -HUP "$(cat /run/sshd.pid)"; sleep 1; }
snap() { for f in /etc/ssh/sshd_config.d/* /etc/sudoers.d/* /usr/local/bin/* /usr/local/sbin/* /etc/dockpanel/recovery-access/* /etc/ssh/dockpanel-recovery/*; do [ -f "$f" ] && sha256sum "$f"; done 2>/dev/null | sort; }
match_blocks() { cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | grep -Eci "^[[:space:]]*match[[:space:]]+user[[:space:]]+$U\b"; }

# Data to pull
mkdir -p /var/backups/dockpanel/db /home/bastien/projects /home/bastien/apps
echo backup-1 > /var/backups/dockpanel/db/dump.sql; echo p > /home/bastien/projects/p.txt; echo a > /home/bastien/apps/a.txt
ssh-keygen -q -t ed25519 -N '' -f /root/k -C nas@it
useradd -m -u 1500 -s /bin/bash bastien
echo SECRET=1 > /home/bastien/projects/.env; chown bastien:bastien /home/bastien/projects/.env; chmod 0600 /home/bastien/projects/.env
echo root-key > /var/backups/dockpanel/db/secret.key; chmod 0600 /var/backups/dockpanel/db/secret.key

echo "── 1. the hand-made legacy setup ──"
useradd -m -s /bin/sh "$U"
echo "$U:$LEGACY_PW" | chpasswd
install -m 0644 /out/98-nas-pull.conf /etc/ssh/sshd_config.d/98-nas-pull.conf
install -m 0440 /out/nas-pull.sudoers /etc/sudoers.d/nas-pull
install -m 0755 /out/nas-pull-shell /usr/local/bin/nas-pull-shell
install -m 0755 /out/nas-pull-rrsync /usr/local/sbin/nas-pull-rrsync
/usr/sbin/sshd -E /tmp/sshd.log
sleep 1
check "legacy: password pull works" pw_pull 127.0.0.2 "$LEGACY_PW" /tmp/legacy
SHADOW_BEFORE=$(sha256sum /etc/shadow)

echo "── 2. adoption (one transaction) ──"
dump RA_IPS=127.0.0.2,10.9.0.0/16 RA_PW_AUTH=1 RA_KEYS="$(cat /root/k.pub)"
check "install script exits 0" apply apply 1 "$U" yes
for f in /etc/ssh/sshd_config.d/98-nas-pull.conf /etc/sudoers.d/nas-pull /usr/local/bin/nas-pull-shell /usr/local/sbin/nas-pull-rrsync; do
  refute "legacy file removed: $f" test -e "$f"
done
check "exactly one Match block for $U" test "$(match_blocks)" = 1
check "/etc/shadow untouched" test "$(sha256sum /etc/shadow)" = "$SHADOW_BEFORE"
check "sshd -t clean" sshd -t
check "sudoers valid (visudo -c)" visudo -c
check "sudoers 0440 root" test "$(stat -c '%a %U' /etc/sudoers.d/dockpanel-recovery)" = "440 root"
check "wrapper config root-owned 0644" test "$(stat -c '%a %U' /etc/dockpanel/recovery-access/wrapper.conf)" = "644 root"
check "authorized_keys has restrict,from=" grep -q '^restrict,from="127.0.0.2,10.9.0.0/16" ssh-ed25519 ' /etc/ssh/dockpanel-recovery/authorized_keys
T_ALLOWED=$(sshd -T -C user=$U,host=h,addr=127.0.0.2)
T_OTHER=$(sshd -T -C user=$U,host=h,addr=127.0.0.3)
echo "    sshd -T addr=127.0.0.2: $(grep -iE '^(allowusers|forcecommand|passwordauthentication) ' <<<"$T_ALLOWED" | tr '\n' ';')"
echo "    sshd -T addr=127.0.0.3: $(grep -iE '^(allowusers|forcecommand|passwordauthentication) ' <<<"$T_OTHER" | tr '\n' ';')"
check "sshd -T: forcecommand is the panel shell" grep -qx "forcecommand /usr/local/bin/dockpanel-recovery-shell" <<<"$T_ALLOWED"
ALLOWUSERS=$(grep -i '^allowusers ' <<<"$T_OTHER" | sort | tr '\n' ' ')
check "sshd -T: allowusers lists only the allowed sources" test "$ALLOWUSERS" = "allowusers nas-pull@10.9.0.0/16 allowusers nas-pull@127.0.0.2 "
refute "sshd -T: 127.0.0.3 is not in allowusers" grep -qi "^allowusers $U@127.0.0.3" <<<"$T_OTHER"
hup

echo "── 2b. path resolution helper (the agent's realpath step) ──"
mkdir -p /srv && ln -sfn /etc /srv/etclink
RES=$(sh /stage/resolve.sh /var/backups/dockpanel /home/bastien/projects/ /srv/etclink /nope /etc/hostname)
check "resolve.sh: canonical dirs, symlink followed, missing and non-dir reported" test "$RES" = "$(printf 'DIR /var/backups/dockpanel\nDIR /home/bastien/projects\nDIR /etc\nMISSING\nNOTDIR')"

echo "── 3./4. real logins and pulls ──"
check "password pull from allowed 127.0.0.2 (legacy password kept)" pw_pull 127.0.0.2 "$LEGACY_PW" /tmp/p1
check "pulled the data folder content" test "$(cat /tmp/p1/db/dump.sql)" = backup-1
refute "password pull from 127.0.0.3 refused" pw_pull 127.0.0.3 "$LEGACY_PW" /tmp/p2
check "key pull from allowed 127.0.0.2" key_pull 127.0.0.2 /tmp/k1
refute "key pull from 127.0.0.3 refused" key_pull 127.0.0.3 /tmp/k2
check "sshd logged the AllowUsers refusal" grep -q "not allowed because not listed in AllowUsers" /tmp/sshd.log
check "other binds reachable (/projects, /apps)" bash -c "rsync -a -e 'ssh $SSHO -i /root/k -o BatchMode=yes -o BindAddress=127.0.0.2' $U@127.0.0.1:/projects/p.txt $U@127.0.0.1:/apps/a.txt /tmp/"
refute "push (rsync write) refused" rsync -a -e "ssh $SSHO -i /root/k -o BatchMode=yes -o BindAddress=127.0.0.2" /etc/hostname "$U@127.0.0.1:/data/x"
refute "shell command refused" ssh $SSHO -i /root/k -o BatchMode=yes -o BindAddress=127.0.0.2 "$U@127.0.0.1" id
refute "host /etc invisible in the jail" rsync -a -e "ssh $SSHO -i /root/k -o BatchMode=yes -o BindAddress=127.0.0.2" "$U@127.0.0.1:/etc/shadow" /tmp/shadow
refute "--rsync-path escape refused" rsync -a --rsync-path="sh -c id" -e "ssh $SSHO -i /root/k -o BatchMode=yes -o BindAddress=127.0.0.2" "$U@127.0.0.1:/data/" /tmp/x
FWD=$(echo | timeout 10 ssh $SSHO -i /root/k -o BatchMode=yes -o BindAddress=127.0.0.2 -W 127.0.0.1:22 "$U@127.0.0.1" 2>/dev/null)
refute "TCP forwarding (ssh -W) refused" test -n "$FWD"
check "data still intact (read-only)" test "$(cat /var/backups/dockpanel/db/dump.sql)" = backup-1
check "0600 file of another uid (bastien .env) pulled" bash -c "rsync -a -e 'ssh $SSHO -i /root/k -o BatchMode=yes -o BindAddress=127.0.0.2' $U@127.0.0.1:/projects/.env /tmp/env.pulled && test \"\$(cat /tmp/env.pulled)\" = SECRET=1"
check "root-owned 0600 backup pulled" bash -c "rsync -a -e 'ssh $SSHO -i /root/k -o BatchMode=yes -o BindAddress=127.0.0.2' $U@127.0.0.1:/data/db/secret.key /tmp/key.pulled && test \"\$(cat /tmp/key.pulled)\" = root-key"

echo "── 4b. the bwrap sandbox itself (production flags, command filter removed) ──"
echo "    $(bwrap --version)"
sed '/^log "commande: \$CMD"$/,/^log "lecture autorisée: \$CMD"$/d' /usr/local/sbin/dockpanel-recovery-rsync > /tmp/probe
check "probe still runs the production bwrap line" grep -q -- '--cap-drop ALL --cap-add CAP_DAC_READ_SEARCH' /tmp/probe
check "sandbox: uid 0" test "$(sh /tmp/probe 'id -u')" = 0
CAPS=$(sh /tmp/probe 'cat /proc/self/status')
check "sandbox: only CAP_DAC_READ_SEARCH effective (CapEff 0x4)" grep -Eq '^CapEff:[[:space:]]+0000000000000004$' <<<"$CAPS"
check "sandbox: no_new_privs set (no exec can regain a capability)" grep -q "no_new_privs: 1" <<<"$(sh /tmp/probe 'setpriv -d')"
check "sandbox: a nested exec keeps CapEff 0x4" grep -Eq '^CapEff:[[:space:]]+0000000000000004$' <<<"$(sh /tmp/probe 'env cat /proc/self/status')"
refute "sandbox: mknod fails" sh /tmp/probe 'mknod /tmp/n c 1 3'
refute "sandbox: mount fails" sh /tmp/probe 'mount -t tmpfs none /tmp'
refute "sandbox: write into an exposed folder fails" sh /tmp/probe 'touch /data/new'
refute "sandbox: chown fails" sh /tmp/probe 'chown 1500 /tmp'
check "sandbox: other uid 0600 file readable" test "$(sh /tmp/probe 'cat /projects/.env')" = SECRET=1
refute "sandbox: no network" sh /tmp/probe 'rsync rsync://127.0.0.1/'
refute "sandbox: host /etc absent" sh /tmp/probe 'cat /etc/shadow'

echo "── 5. rollback ──"
BEFORE=$(snap)
dump RA_IPS=127.0.0.2 RA_PW_AUTH=1 RA_KEYS="$(cat /root/k.pub)"
printf '\tBogusKeyword yes\n' >> /stage/dropin
apply apply 0 "$U" yes 2>/tmp/err; rc=$?
check "sshd -t failure -> exit 11" test "$rc" = 11
check "previous files restored byte-identical (sshd -t)" test "$(snap)" = "$BEFORE"
printf 'Match User %s\n\tForceCommand /bin/true\n' "$U" > /etc/ssh/sshd_config.d/10-competing.conf
BEFORE=$(snap)
dump RA_IPS=127.0.0.2 RA_PW_AUTH=1 RA_KEYS="$(cat /root/k.pub)"
apply apply 0 "$U" yes 2>/tmp/err; rc=$?
check "competing earlier Match block -> exit 12" test "$rc" = 12
check "previous files restored byte-identical (-T read-back)" test "$(snap)" = "$BEFORE"
rm -f /etc/ssh/sshd_config.d/10-competing.conf
dump RA_IPS=127.0.0.2 RA_PW_AUTH=1 RA_KEYS="$(cat /root/k.pub)"
echo 'not sudoers syntax (' > /stage/sudoers
BEFORE=$(snap)
apply apply 0 "$U" yes 2>/tmp/err; rc=$?
check "visudo failure -> exit 10" test "$rc" = 10
check "nothing changed after visudo refusal" test "$(snap)" = "$BEFORE"
printf 'AllowTcpForwarding yes\nPermitTTY yes\n' > /etc/ssh/sshd_config.d/01-global.conf
dump RA_IPS=127.0.0.2 RA_PW_AUTH=1 RA_KEYS="$(cat /root/k.pub)"
check "earlier global AllowTcpForwarding yes: apply still accepted (Match wins)" apply apply 0 "$U" yes; hup
FWD=$(echo | timeout 10 ssh $SSHO -i /root/k -o BatchMode=yes -o BindAddress=127.0.0.2 -W 127.0.0.1:22 "$U@127.0.0.1" 2>/dev/null)
refute "earlier global AllowTcpForwarding yes: forwarding still refused" test -n "$FWD"
printf 'Match User %s\n\tAllowTcpForwarding yes\n' "$U" > /etc/ssh/sshd_config.d/10-competing.conf
BEFORE=$(snap)
dump RA_IPS=127.0.0.2 RA_PW_AUTH=1 RA_KEYS="$(cat /root/k.pub)"
apply apply 0 "$U" yes 2>/tmp/err; rc=$?
check "competing Match re-enabling forwarding -> exit 12" test "$rc" = 12
check "  message names the keyword" grep -q allowtcpforwarding /tmp/err
check "  previous files restored byte-identical" test "$(snap)" = "$BEFORE"
rm -f /etc/ssh/sshd_config.d/10-competing.conf /etc/ssh/sshd_config.d/01-global.conf
dump RA_IPS=127.0.0.2 RA_PW_AUTH=1 RA_KEYS="$(cat /root/k.pub)"
BEFORE=$(snap)
apply apply 0 "$U" no 2>/tmp/err; rc=$?
check "PasswordAuthentication read-back mismatch -> exit 12" test "$rc" = 12
check "  previous files restored byte-identical" test "$(snap)" = "$BEFORE"

echo "── 6. modes ──"
dump RA_IPS=127.0.0.2/31 RA_PW_AUTH=1 RA_KEYS="$(cat /root/k.pub)"
check "network apply (127.0.0.2/31)" apply apply 0 "$U" yes; hup
check "network: password pull from 127.0.0.3 (inside /31)" pw_pull 127.0.0.3 "$LEGACY_PW" /tmp/n1
check "network: key pull from 127.0.0.3 (inside /31)" key_pull 127.0.0.3 /tmp/n2
refute "network: password pull from 127.0.0.4 refused" pw_pull 127.0.0.4 "$LEGACY_PW" /tmp/n3
refute "network: key pull from 127.0.0.4 refused" key_pull 127.0.0.4 /tmp/n4
dump RA_IPS=127.0.0.2 RA_PW_AUTH=0 RA_KEYS="$(cat /root/k.pub)"
check "key-only apply" apply apply 0 "$U" no; hup
refute "key-only: password login refused" pw_pull 127.0.0.2 "$LEGACY_PW" /tmp/m1
check "key-only: key pull works" key_pull 127.0.0.2 /tmp/m2
dump RA_IPS= RA_PW_AUTH=1 RA_KEYS="$(cat /root/k.pub)" RA_PASSWORD='agent-hashed-password-42'
chpasswd -e < /stage/chpasswd.in
check "open apply (no IP list)" apply apply 0 "$U" yes; hup
check "open: agent-hashed password works from 127.0.0.3" pw_pull 127.0.0.3 'agent-hashed-password-42' /tmp/m3
check "open: authorized_keys without from=" grep -q '^restrict ssh-ed25519 ' /etc/ssh/dockpanel-recovery/authorized_keys
cp /stage/dropin-disabled /stage/dropin
check "disable" apply disable 1 "$U" no; usermod -L "$U"; usermod -s /usr/sbin/nologin "$U"; hup
for f in /etc/sudoers.d/dockpanel-recovery /usr/local/bin/dockpanel-recovery-shell /usr/local/sbin/dockpanel-recovery-rsync /etc/ssh/dockpanel-recovery/authorized_keys /etc/dockpanel/recovery-access/wrapper.conf; do
  refute "disabled: $f removed" test -e "$f"
done
check "disabled: deny-only Match block left" grep -q "DenyUsers $U" /etc/ssh/sshd_config.d/98-dockpanel-recovery.conf
check "disabled: still exactly one Match block" test "$(match_blocks)" = 1
check "disabled: account and home kept" test -d /home/$U
install -d -o "$U" -g "$U" -m 0700 /home/$U/.ssh
install -o "$U" -g "$U" -m 0600 /root/k.pub /home/$U/.ssh/authorized_keys
refute "disabled: password login refused" pw_pull 127.0.0.3 'agent-hashed-password-42' /tmp/m4
refute "disabled: key login refused" key_pull 127.0.0.2 /tmp/m5
refute "disabled: key in ~/.ssh cannot run a command" ssh $SSHO -i /root/k -o BatchMode=yes -o BindAddress=127.0.0.2 "$U@127.0.0.1" id
FWD=$(echo | timeout 10 ssh $SSHO -i /root/k -o BatchMode=yes -o BindAddress=127.0.0.2 -W 127.0.0.1:22 "$U@127.0.0.1" 2>/dev/null)
refute "disabled: key in ~/.ssh cannot open a tunnel" test -n "$FWD"
check "disabled: sshd refused by DenyUsers" grep -q "listed in DenyUsers" /tmp/sshd.log
check "sshd -t clean after disable" sshd -t

echo
echo "PASS=$PASS FAIL=$FAIL"
[ "$FAIL" = 0 ]
EOS

echo "── run ──"
docker run --rm --privileged -v "$OUT_HOST:/out" "$IMG" bash /out/it.sh
