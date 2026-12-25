#!/usr/bin/env sh
# Packs a built netprobe as an Ubuntu/Debian package.
#
#   ./installer/ubuntu/build-deb.sh [PROGRAM] [OUTPUT]
#
# PROGRAM defaults to target/release/netprobe, OUTPUT to dist/netprobe-ubuntu.deb.
# It runs on the Ubuntu release it was built on and newer ones.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../.."

bin=${1:-target/release/netprobe}
out=${2:-dist/netprobe-ubuntu.deb}
version=$(sed -n 's/^version *= *"\(.*\)"/\1/p' Cargo.toml | head -n1)
arch=$(dpkg --print-architecture)
# The newest C library function it uses decides which systems it runs on.
glibc=$(objdump -T "$bin" | grep -o 'GLIBC_[0-9.]*' | sort -Vu | tail -n1 | cut -d_ -f2)

root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
chmod 755 "$root"
doc=$root/usr/share/doc/netprobe
install -Dm755 "$bin" "$root/usr/bin/netprobe"
install -Dm644 "$here/debian/netprobe.service" "$root/usr/lib/systemd/system/netprobe.service"
install -Dm644 "$here/debian/ufw-profile" "$root/etc/ufw/applications.d/netprobe"
install -Dm644 "$here/debian/copyright" "$doc/copyright"
install -Dm644 README.md "$doc/README.md"
gzip -9n < CHANGELOG.md > "$doc/CHANGELOG.md.gz"
chmod 644 "$doc/CHANGELOG.md.gz"

cat > "$root/changelog" <<END
netprobe ($version) stable; urgency=medium

  * See CHANGELOG.md.gz in this folder.

 -- meowserkat <meowserkat@users.noreply.github.com>  $(LC_ALL=C date -R)
END
gzip -9n < "$root/changelog" > "$doc/changelog.gz"
chmod 644 "$doc/changelog.gz"
rm "$root/changelog"

mkdir "$root/DEBIAN"
for f in config preinst postinst prerm postrm; do
    install -m755 "$here/debian/$f" "$root/DEBIAN/$f"
done
install -m644 "$here/debian/templates" "$root/DEBIAN/templates"
echo /etc/ufw/applications.d/netprobe > "$root/DEBIAN/conffiles"
cat > "$root/DEBIAN/control" <<END
Package: netprobe
Version: $version
Architecture: $arch
Maintainer: meowserkat <meowserkat@users.noreply.github.com>
Installed-Size: $(du -sk --exclude=DEBIAN "$root" | cut -f1)
Depends: libc6 (>= $glibc), adduser, debconf (>= 0.5) | debconf-2.0, init-system-helpers (>= 1.54)
Section: net
Priority: optional
Homepage: https://github.com/meowserkat/claude-projects/tree/main/netprobe
Description: self-hosted speed test and packet loss server
 A web page on https port 9000 that measures download, upload, latency and
 jitter to this computer, and a UDP echo on port 9001 for packet loss tests.
 It runs as a service that starts with the computer.
END

mkdir -p "$(dirname "$out")"
dpkg-deb --root-owner-group -Zxz --build "$root" "$out"
