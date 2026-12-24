# netprobe

Self-hosted internal speed test and packet loss test written in Rust. It is a single binary with no crate dependencies and OpenSSL built in.

- **Web UI over HTTPS on port 9000:** latency and jitter, multi-stream download and upload, connection grade (latency under load), "good enough for" ratings, live throughput graph, public history.
- **Result IDs and share links:** every test gets an ID like `K7Q2-M9XD` and a link such as `https://speed.corp.lan:9000/r/K7Q2-M9XD` showing speeds, latency, jitter, packet loss and time.
- **Admin page** at `/admin`, behind a username and password: every result with the tester's computer name, IP and browser; lookup by result ID; CSV export; show or hide main-page widgets; certificates; password.
- **UDP echo on port 9001** for real packet loss tests with `netprobe client`.

See [CHANGELOG.md](CHANGELOG.md) for the version history.

## Run on another machine (nothing to install)

The release is a single file with OpenSSL built in. On Windows the C runtime is built in too, so the PC doesn't need the Visual C++ Redistributable.

| OS | Copy this file | Start it |
|---|---|---|
| Windows 10/11 (64-bit) | `netprobe.exe` | `.\netprobe.exe serve` |
| Linux (64-bit, glibc 2.17+) | `netprobe` | `./netprobe serve` |

Put it in its own folder: netprobe creates a `data` folder next to where you start it.

## Build a release

You build on one machine; the result runs anywhere. The build machine needs Rust (https://rustup.rs) and OpenSSL 3 with its static libraries.

### Windows

1. Install the full **Win64 OpenSSL v3.x** (not "Light") from https://slproweb.com/products/Win32OpenSSL.html, keeping the default folder `C:\Program Files\OpenSSL-Win64`.
2. Run:

```powershell
cd netprobe
powershell -ExecutionPolicy Bypass -File .\build-release.ps1
```

This produces `dist\netprobe\netprobe.exe` and `dist\netprobe-windows.zip`.

If OpenSSL is installed somewhere else, set `$env:OPENSSL_DIR = "D:\path\to\OpenSSL-Win64"` first. Windows Firewall asks to allow netprobe the first time it runs; allow it on private networks.

### Linux / macOS

| OS | Build package |
|---|---|
| Debian / Ubuntu | `sudo apt install libssl-dev` |
| Fedora / RHEL | `sudo dnf install openssl-devel openssl-static` |
| macOS | `brew install openssl@3` |

```sh
./build-release.sh
```

This produces `dist/netprobe/netprobe` and `dist/netprobe-linux.tar.gz` (or `-darwin` on macOS).

### Plain cargo build

`cargo build --release` also produces a standalone binary at `target/release/netprobe(.exe)`; the scripts add a dependency check and packaging. To link OpenSSL as a shared library instead (smaller file, but every machine then needs OpenSSL 3), set `NETPROBE_DYNAMIC_OPENSSL=1` before building.

## First start

Open `https://<server>:9000/`. On first start netprobe:

1. creates `./data/`
2. generates a self-signed certificate (your browser will warn until you upload a trusted one)
3. creates the admin account and prints its password **once**:

```
2026-11-08 16:27:42.584  INFO Generated admin password (user 'admin'): kq7m-x3bt-9hwe-p2rf
```

Sign in at `https://<server>:9000/admin` and change the password under **Account**. To choose the password yourself instead, start with `--admin-password "..."`. Forgot it? Stop netprobe and run:

```sh
netprobe reset-password            # prints a new random password
netprobe reset-password --password "my new password"
```

Upgrading from 0.0.2-0.0.5: your old admin token becomes the admin password (username `admin`), and the log says so on the first start.

## Admin page

| Tab | What it does |
|---|---|
| **Results** | Every test with time, result ID, computer name, IP address, speeds, ping, jitter, loss, loaded latency and browser. Search by result ID, computer name or IP; click a row for every recorded figure and the share link. Export to CSV, or clear. |
| **Widgets** | Show or hide each part of the main page, and set the default duration and stream count. Hidden figures are still measured and recorded. |
| **Certificate** | See the current certificate; generate a new self-signed one for the hostnames and IPs you list; or upload your own. Changes apply immediately. |
| **Account** | Change the admin password. |

**Computer names.** Browsers never reveal the computer's name, so netprobe looks it up from the tester's IP address: first with reverse DNS (works on most domain networks), then by asking the PC for its Windows (NetBIOS) name on UDP port 137. If neither answers, the column says "unknown". Behind a VPN or NAT, the name is that of the gateway.

**Result IDs.** After each test the user sees their ID and share link. They can give the ID to IT, and you can paste it into the search box under Results; the ID is accepted in any case, with or without the dash. Anyone with the link sees the measurements and time, but never the IP address, computer name or browser.

## Updating

Every release ships as `netprobe.zip` with the same top-level `netprobe/` folder and the same file names. Unzip it over your existing copy and rebuild:

```sh
unzip -o netprobe.zip
cd netprobe && cargo build --release
```

Your `data/` folder (certificates, admin password, settings, results) is never included in the zip, so it is left untouched. The current version is in `Cargo.toml` and `CHANGELOG.md`, and `netprobe --version` prints it.

## Upload a certificate

Sign in at `https://<server>:9000/admin`, open **Certificate**, and drop in your certificate (or full chain) and private key as PEM files. A single combined PEM also works. The key must be unencrypted. netprobe checks that the certificate matches the key and switches to it immediately, with no restart. The files are saved as `data/cert.pem` and `data/key.pem` and are used on every later start.

From the command line instead:

```sh
cat fullchain.pem privkey.pem | curl -k -X POST \
  -u admin:YOUR_PASSWORD \
  --data-binary @- https://localhost:9000/api/admin/cert
```

Certificate priority at startup: uploaded certificate, then `--cert`/`--key`, then self-signed. To make a new self-signed certificate with your server's real name and IP in it (so browsers stop complaining about a name mismatch, once trusted), use **Generate a self-signed certificate** on the same tab.

## Options

```
netprobe serve [--listen 0.0.0.0:9000] [--udp 0.0.0.0:9001] [--data-dir ./data]
               [--cert FILE --key FILE] [--admin-password PW] [--max-download-mb 2048]
netprobe reset-password [--data-dir ./data] [--password PW]
netprobe client HOST[:9001] [--count 1000] [--interval-ms 10] [--size 64] [--timeout-ms 2000]
netprobe --version
```

## Docker

```sh
docker build -t netprobe .
docker run -d --name netprobe -p 9000:9000 -p 9001:9001/udp -v netprobe-data:/data netprobe
docker logs netprobe        # shows the admin password on first start
```

## systemd

```sh
sudo cp target/release/netprobe /usr/local/bin/
sudo cp netprobe.service /etc/systemd/system/
sudo systemctl enable --now netprobe
journalctl -u netprobe | grep "admin password"
```

Data is kept in `/var/lib/netprobe`.

## True UDP packet loss

Browsers can't send raw UDP, so the in-page "probe loss" uses timed HTTPS requests. That catches stalls and drops, but TCP hides individual lost packets. For real packet loss, run from another machine:

```sh
netprobe client server.lan:9001 --count 1000 --interval-ms 10 --size 64
```

The output shows upstream and downstream loss separately, plus duplicates, reordering, RTT min/avg/max and p50/p95/p99, and jitter. Use `--size 1472` to test full-size packets.

## Notes

- **Firewall:** open 9000/tcp and 9001/udp.
- **Browser streams** are capped at 5. Browsers allow only 6 connections per server, and one is kept free so latency can be measured during the transfer.
- **Computer-name lookups** need the server to reach the testers on UDP 137 (NetBIOS) or a DNS server with reverse (PTR) records.
- **Admin sign-in** locks for 15 minutes after 8 wrong passwords from the same IP address (for IPv6, the same /64 network). Sessions last 12 hours from last use.
- **Limits:** 1,024 open connections in total and 128 per address (a browser uses up to 6), and 60 saved results per address in 10 minutes. Behind a reverse proxy or NAT, everyone counts as one address. Saving stops when `data/results.jsonl` reaches 32 MB; export and clear the results to continue.
- **File permissions:** the password file, private keys and results are readable only by the account that runs netprobe (on Windows also SYSTEM and Administrators). On Windows, also keep `netprobe.exe` in a folder that other users can't change, such as one inside your user profile.
- **Reverse proxy:** pass the original `Host` header on, so older browsers aren't refused when they sign in.
- **Internal use only:** anyone who can reach the server can pull gigabytes of data. Don't expose it to the internet.

## API

| Method | Path | |
|---|---|---|
| GET | `/download?bytes=N` | N random bytes |
| POST | `/upload` | body discarded, returns `{"bytes","ms"}` |
| GET | `/ping`, `/healthz` | latency probe, liveness |
| GET | `/api/info` | version, client IP, TLS version, UDP port |
| GET | `/api/settings` | hidden widgets and test defaults |
| POST | `/api/results?down=..&up=..&ping=..` | save a result; returns `{"id","url"}` |
| GET | `/api/results` | public history: measurements only (empty when the history widget is hidden) |
| GET | `/api/result/<id>` | one result: measurements and time |
| GET | `/r/<id>` | share page |

Admin endpoints need a signed-in session, or HTTP Basic auth (`curl -u admin:PASSWORD`):

| Method | Path | |
|---|---|---|
| GET / DELETE | `/api/admin/results` | all results with every field / delete all |
| POST | `/api/admin/settings` | `hidden=a,b&duration=10&streams=5` |
| POST | `/api/admin/password` | `current=..&new=..` |
| GET / POST / DELETE | `/api/admin/cert` | view / upload PEM / revert to self-signed |
| POST | `/api/admin/cert/selfsigned` | `names=host,10.0.0.5,...` |
