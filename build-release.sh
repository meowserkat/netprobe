#!/usr/bin/env sh
# Builds a standalone Linux/macOS release of netprobe.
#
#   ./build-release.sh
#
# Output (same names every release, so it can be extracted over the last one):
#   dist/netprobe/netprobe         the program: copy this one file to another machine
#   dist/netprobe-<os>.tar.gz      the same folder, archived
#   dist/netprobe-ubuntu.deb       installer for Ubuntu and Debian (when built on one of those)
#
# Build machine needs: Rust and the OpenSSL development package
# (Debian/Ubuntu: libssl-dev, Fedora: openssl-devel, macOS: brew install openssl@3).
# Machines that only RUN netprobe need nothing installed: OpenSSL is built in.
set -eu
cd "$(dirname "$0")"

version=$(sed -n 's/^version *= *"\(.*\)"/\1/p' Cargo.toml | head -n1)
echo "Building netprobe $version (standalone)..."
unset NETPROBE_DYNAMIC_OPENSSL
cargo build --release

bin=target/release/netprobe
os=$(uname -s | tr '[:upper:]' '[:lower:]')

# Check the program doesn't need any library outside the base OS.
if command -v ldd >/dev/null 2>&1 && [ "$os" = linux ]; then deps=$(ldd "$bin" 2>&1 || true)
elif command -v otool >/dev/null 2>&1; then deps=$(otool -L "$bin")
else deps=""; fi
if echo "$deps" | grep -Eiq 'libssl|libcrypto'; then
  echo "WARNING: netprobe still depends on a shared OpenSSL library:"; echo "$deps"
else
  echo "OK: OpenSSL is built in; no extra libraries needed."
fi

rm -rf dist && mkdir -p dist/netprobe
cp "$bin" README.md CHANGELOG.md netprobe.service dist/netprobe/
tar -C dist -czf "dist/netprobe-$os.tar.gz" netprobe

if command -v dpkg-deb >/dev/null 2>&1; then installer/ubuntu/build-deb.sh "$bin" dist/netprobe-ubuntu.deb; fi

dist/netprobe/netprobe --version
echo
echo "Done: dist/netprobe/netprobe  and  dist/netprobe-$os.tar.gz"
echo "On the other machine:  ./netprobe serve   then open https://localhost:9000/"
