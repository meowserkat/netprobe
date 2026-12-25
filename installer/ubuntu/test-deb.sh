#!/usr/bin/env bash
# Installs the package for real and checks it. For a throwaway computer such as a CI runner:
# it removes netprobe and its data.
#
#   sudo ./installer/ubuntu/test-deb.sh dist/netprobe-ubuntu.deb
set -euo pipefail
deb=$(realpath "$1")
export DEBIAN_FRONTEND=noninteractive
url=https://localhost:9000
data=/var/lib/netprobe
old_pw='old "pass" $1'
pw='it'\''s a "new" $pass'

fail() { echo "FAILED: $*"; journalctl -u netprobe --no-pager -n 40 || true; exit 1; }
step() { echo "--- $*"; }
up() { for _ in {1..40}; do curl -ksf "$url/healthz" >/dev/null && return; sleep 0.5; done; fail "no answer on $url"; }
login() { curl -ks -o /dev/null -w '%{http_code}' "$url/api/admin/login" --data-urlencode username=admin --data-urlencode "password=$1"; }
can_sign_in() { [ "$(login "$1")" = 200 ] || fail "cannot sign in: $2"; }
results() { curl -ks -u "admin:$1" "$url/api/admin/results" | grep -o '"id"' | wc -l; }
save() { curl -ksf -X POST "$url/api/results?down=100&up=50&ping=1" >/dev/null || fail "result not saved"; }

step "takes over from a service set up by hand"
dpkg-deb -x "$deb" /tmp/netprobe-files
install -m755 /tmp/netprobe-files/usr/bin/netprobe /usr/local/bin/netprobe
cat > /etc/systemd/system/netprobe.service <<END
[Service]
ExecStart=/usr/local/bin/netprobe serve --data-dir /var/lib/netprobe
StateDirectory=netprobe
StateDirectoryMode=0700
DynamicUser=yes
[Install]
WantedBy=multi-user.target
END
systemctl daemon-reload
systemctl enable --now netprobe
up
printf '%s\n' "$old_pw" | /usr/local/bin/netprobe reset-password --password-stdin --data-dir "$data"
can_sign_in "$old_pw" "service set up by hand"
save
apt-get install -y "$deb"
up
[ "$(systemctl show -p FragmentPath --value netprobe)" = /usr/lib/systemd/system/netprobe.service ] || fail "old service file still used"
[ -d "$data" ] && [ ! -L "$data" ] || fail "data not moved"
can_sign_in "$old_pw" "after taking over"
[ "$(results "$old_pw")" = 1 ] || fail "result lost"
apt-get purge -y netprobe
rm -f /usr/local/bin/netprobe /etc/systemd/system/netprobe.service.old
[ ! -e "$data" ] || fail "purge left data"

step "first install without a password: nobody can sign in"
apt-get install -y "$deb"
up
[ "$(login '')" = 403 ] || fail "sign-in without a password"
apt-get purge -y netprobe

step "first install with a password"
echo "netprobe netprobe/password password $pw" | debconf-set-selections
apt-get install -y "$deb"
up
can_sign_in "$pw" "password from the installer"
if grep -rqF 'a "new" $pass' /var/cache/debconf; then fail "password left in debconf"; fi
[ "$(systemctl is-enabled netprobe)" = enabled ] || fail "does not start with the computer"
[ "$(ps -o user= -p "$(systemctl show -p MainPID --value netprobe)")" = netprobe ] || fail "wrong account"
[ "$(stat -c '%a %U' "$data")" = "700 netprobe" ] || fail "data folder is not private"
grep -q '^scrypt\$' "$data/admin-password" || fail "password hash"
[ "$(login wrong)" = 401 ] || fail "wrong password accepted"
save
if grep -q '"ip"' "$data/results.enc"; then fail "results not encrypted"; fi

step "asks for the password on a terminal, and again when it is too short"
apt-get purge -y netprobe
python3 - "$deb" <<'END'
import os, pty, select, sys
pid, fd = pty.fork()
if pid == 0:
    os.environ["DEBIAN_FRONTEND"] = "readline"
    os.execvp("dpkg", ["dpkg", "-i", sys.argv[1]])
answers = ["short", "short", "typed password", "typed password"]
while True:
    if select.select([fd], [], [], 3 if answers else 30)[0]:
        try:
            os.write(1, os.read(fd, 4096))
        except OSError:
            break
    elif answers:
        os.write(fd, (answers.pop(0) + "\n").encode())
    else:
        os.kill(pid, 15)
        sys.exit("FAILED: still asking")
END
up
can_sign_in "typed password" "password typed during the install"
pw="typed password"
save

step "certificate"
cert=$(openssl s_client -connect localhost:9000 </dev/null 2>/dev/null | openssl x509 -noout -startdate -enddate | cut -d= -f2)
days=$(( ($(date -d "$(tail -n1 <<<"$cert")" +%s) + 1 - $(date -d "$(head -n1 <<<"$cert")" +%s)) / 86400 ))
[ "$days" = 47 ] || fail "certificate is valid for $days days"

step "packet loss echo and the page"
netprobe client localhost --count 20 | tee /tmp/client.txt
curl -ks "$url/" | grep -q '"/admin"' && fail "page links to the admin page"

step "restarts after a crash"
kill -9 "$(systemctl show -p MainPID --value netprobe)"
sleep 6
up

step "update keeps password and results, and restarts the service"
before=$(systemctl show -p MainPID --value netprobe)
apt-get install -y --reinstall "$deb"
up
[ "$(systemctl show -p MainPID --value netprobe)" != "$before" ] || fail "not restarted"
can_sign_in "$pw" "after the update"
[ "$(results "$pw")" = 1 ] || fail "result lost"

step "new password while running"
echo "another password" | netprobe reset-password --password-stdin
can_sign_in "another password" "after reset-password"
[ "$(login "$pw")" = 401 ] || fail "old password still works"

step "remove keeps the data, purge deletes it"
apt-get remove -y netprobe
[ -e "$data/admin-password" ] || fail "remove deleted the data"
if systemctl is-active -q netprobe; then fail "still running"; fi
apt-get install -y "$deb"
up
can_sign_in "another password" "after installing again"
apt-get purge -y netprobe
[ ! -e "$data" ] || fail "purge left data"
if id netprobe 2>/dev/null; then fail "purge left the account"; fi
echo "All package checks passed."
