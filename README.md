# netprobe

Self-hosted internal speed test and packet loss test written in Rust. It is a single binary with no crate dependencies and OpenSSL built in.

- **Web UI over HTTPS on port 9000:** latency and jitter, multi-stream download and upload, connection grade (latency under load), "good enough for" ratings, live throughput graph, public history.
- **Result IDs and share links:** every test gets an ID like `K7Q2-M9XD` and a link such as `https://speed.corp.lan:9000/r/K7Q2-M9XD` showing speeds, latency, jitter, packet loss and time.
- **Admin page** at `/admin`, behind a username and password: every result with the tester's computer name, IP and browser; lookup by result ID; CSV export; show or hide main-page widgets; certificates; password.
- **UDP echo on port 9001** for real packet loss tests with `netprobe client`.

See [CHANGELOG.md](CHANGELOG.md) for the version history.

## Install

Both installers register a service that starts with the computer, ask for the admin password the first time, and update an older version when you run a newer one. Nothing else has to be installed.

| | Windows 10/11 (64-bit) | Ubuntu 22.04 or newer (64-bit PC) |
|---|---|---|
| Download | [netprobe-setup.zip](https://github.com/meowserkat/netprobe/releases/download/netprobe-latest/netprobe-setup.zip) | [netprobe-ubuntu.deb](https://github.com/meowserkat/netprobe/releases/download/netprobe-latest/netprobe-ubuntu.deb) |
| Install or update | Extract the zip and open `netprobe-setup.exe`. If Windows SmartScreen appears, choose **More info**, then **Run anyway**: the file isn't signed. | `sudo apt install ./netprobe-ubuntu.deb` |
| Data | `C:\ProgramData\netprobe` | `/var/lib/netprobe` |
| Service account | `NT SERVICE\netprobe` | `netprobe` |
| Log | `C:\ProgramData\netprobe\netprobe.log` | `journalctl -u netprobe` |
| Firewall | Opened for private and domain networks | If ufw is on: `sudo ufw allow netprobe` |
| Uninstall | Settings > Apps. Asks whether to delete the data. | `sudo apt remove netprobe`, or `purge` to delete the data too |

Then open `https://<server>:9000/`. The admin page is at `https://<server>:9000/admin`, user name `admin`; the speed test page has no link to it.

**New admin password.** This works while netprobe is running, and prints a random password. To choose it yourself, add `--password-stdin`, then type it and press Enter:

```powershell
# Windows, in PowerShell as administrator
& "C:\Program Files\netprobe\netprobe.exe" reset-password
```

```sh
# Ubuntu
sudo netprobe reset-password
```

**Without questions.** On Windows, set the environment variable `NETPROBE_ADMIN_PASSWORD` and run `netprobe-setup.exe /S`. On Ubuntu:

```sh
echo "netprobe netprobe/password password YOUR_PASSWORD" | sudo debconf-set-selections
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y ./netprobe-ubuntu.deb
```

Without a password nobody can sign in until you run `reset-password`.

**Moving from a copy you started yourself on Windows.** Close that netprobe window, install, then copy its `data` folder over in PowerShell as administrator. The password, certificates and results come along:

```powershell
Stop-Service netprobe
Copy-Item C:\path\to\netprobe\data\* C:\ProgramData\netprobe -Recurse -Force
Start-Service netprobe
```

On Linux, the package takes over a service that was set up as this README described before 0.0.14, including its data.

## Run without installing

The program is a single file with OpenSSL built in. On Windows the C runtime is built in too, so the PC doesn't need the Visual C++ Redistributable.

| OS | Copy this file | Start it |
|---|---|---|
| Windows 10/11 (64-bit) | `netprobe.exe` | `.\netprobe.exe serve` |
| Linux (64-bit) | `netprobe` | `./netprobe serve` |

Put it in its own folder: netprobe creates a `data` folder next to where you start it. On Linux it needs a system at least as new as the one it was built on.

## Build a release

You build on one machine; the result runs anywhere. The build machine needs Rust (https://rustup.rs) and OpenSSL 3 with its static libraries.

### Windows

1. Install the full **Win64 OpenSSL v3.x** (not "Light") from https://slproweb.com/products/Win32OpenSSL.html, keeping the default folder `C:\Program Files\OpenSSL-Win64`.
2. Run:

```powershell
cd netprobe
powershell -ExecutionPolicy Bypass -File .\build-release.ps1
```

This produces `dist\netprobe\netprobe.exe` and `dist\netprobe-windows.zip`, and `dist\netprobe-setup.zip` if [NSIS 3](https://nsis.sourceforge.io) is installed.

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

This produces `dist/netprobe/netprobe` and `dist/netprobe-linux.tar.gz` (or `-darwin` on macOS). On Ubuntu and Debian it also makes `dist/netprobe-ubuntu.deb`, which runs on that release and newer ones.

### Plain cargo build

`cargo build --release` also produces a standalone binary at `target/release/netprobe(.exe)`; the scripts add a dependency check and packaging. To link OpenSSL as a shared library instead (smaller file, but every machine then needs OpenSSL 3), set `NETPROBE_DYNAMIC_OPENSSL=1` before building.

## First start without the installers

Open `https://<server>:9000/`. On first start netprobe:

1. creates `./data/`
2. generates a self-signed certificate (your browser will warn until you upload a trusted one)
3. creates the admin account and prints its password **once**:

```
2026-11-08 16:27:42.584  INFO Generated admin password (user 'admin'): kq7m-x3bt-9hwe-p2rf
```

Sign in at `https://<server>:9000/admin` and change the password under **Account**. To choose the password yourself instead, put it in the environment variable `NETPROBE_ADMIN_PASSWORD` for the first start (8 characters or more); once a password is saved, the variable is ignored. Don't put passwords on a command line, where other users of the computer can read them. Forgot it? Run this in the same folder; a running netprobe uses the new password right away:

```sh
netprobe reset-password            # prints a new random password
netprobe reset-password --password-stdin   # type the new password and press Enter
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

If you used an installer, run the newer one. For the source code, every release also ships as `netprobe.zip` with the same top-level `netprobe/` folder and the same file names. Unzip it over your existing copy and rebuild:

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
  -u admin \
  --data-binary @- https://127.0.0.1:9000/api/admin/cert
```

curl asks for the password. In a script, put `machine 127.0.0.1 login admin password YOUR_PASSWORD` in a file that only you can read and use `--netrc-file FILE` instead of `-u admin`. Use `-k` only on the server itself: it turns off the certificate check.

The **self-signed certificate** is valid for 47 days, the limit for public certificates from March 2029. netprobe replaces it the day before it expires, with the same key and names, and without a restart. Browsers that were told to trust the old one warn again after that; upload your own certificate to avoid it. netprobe never renews an uploaded certificate.

**Before you accept a warning**, compare the certificate's SHA-256 fingerprint in the browser with the newest one in netprobe's log on the server. If they differ, somebody is between you and the server. The **Certificate** tab shows the fingerprint too.

**With your own certificate**, netprobe tells browsers to use only `https://` for its name for the next 7 days (Strict-Transport-Security). That covers every port of that name, so give netprobe a name of its own if the same computer has other web apps that need plain `http://`. If you go back to a self-signed certificate, those browsers refuse the name until the 7 days are over; use the IP address in the meantime.

Certificate priority at startup: uploaded certificate, then `--cert`/`--key`, then self-signed. To make a new self-signed certificate with your server's real name and IP in it (so browsers stop complaining about a name mismatch, once trusted), use **Generate a self-signed certificate** on the same tab.

## Options

```
netprobe serve [--listen 0.0.0.0:9000] [--udp 0.0.0.0:9001] [--data-dir ./data]
               [--cert FILE --key FILE] [--max-download-mb 2048] [--trusted-proxy IP]
netprobe reset-password [--data-dir ./data] [--password-stdin]
netprobe client HOST[:9001] [--count 1000] [--interval-ms 10] [--size 64] [--timeout-ms 2000]
netprobe --version
```

## Docker

```sh
docker build -t netprobe .
docker run -d --name netprobe -p 9000:9000 -p 9001:9001/udp -v netprobe-data:/data netprobe
docker logs netprobe        # shows the admin password on first start
```

## Other Linux systems

On Ubuntu and Debian, use the package. Elsewhere, build the program and set up the service by hand:

```sh
sudo cp target/release/netprobe /usr/local/bin/
sudo cp netprobe.service /etc/systemd/system/
sudo systemctl enable --now netprobe
sudo netprobe reset-password --data-dir /var/lib/netprobe     # sets the admin password
```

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
- **Admin sign-in** locks for 15 minutes after 8 wrong passwords from the same IP address (for IPv6, the same /64 network, or 32 from the same /48). Sessions last 12 hours from last use and work only from the address that signed in, so you sign in again after changing networks.
- **IPv6:** netprobe listens on IPv4. It also keeps its port taken on the computer's IPv6 addresses, so that no other program there can pose as netprobe, and doesn't start if another program already has it. To serve IPv6, use `--listen [::]:9000`.
- **Limits:** 1,024 open connections in total and 128 per address (a browser uses up to 6), and 60 saved results per address in 10 minutes and 500 in a day. When all connections are taken, the address with the most loses its oldest one to a new visitor. Behind a NAT, everyone counts as one address. Saving stops when `data/results.enc` reaches 44 MB; export and clear the results to continue.
- **Admin password:** stored only as a scrypt hash. Checking it uses 128 MB of memory for a moment, and at most two are checked at once.
- **Saved results** are encrypted with AES-256-GCM in `data/results.enc`. The key is `data/results.key`: back up both, but not in the same place. The encryption protects a copy of the results file on its own; someone who can read the whole data folder can read the results.
- **File permissions:** the password file, keys and results are readable only by the account that runs netprobe (on Windows also SYSTEM and Administrators). On Windows, also keep `netprobe.exe` in a folder that other users can't change, such as one inside your user profile. netprobe doesn't start with a data folder that belongs to another Windows user.
- **Reverse proxy:** pass the original `Host` header on, so older browsers aren't refused when they sign in. Start netprobe with `--trusted-proxy` and the proxy's IP address, and let the proxy add the visitor's address to `X-Forwarded-For`. Without it everyone behind the proxy counts as one address, and any visitor can lock the admin sign-in with wrong passwords. The connection limit always counts the proxy as one address.
- **Other web apps on the same computer:** browsers send netprobe's sign-in cookie to every port of a name. Give netprobe a name of its own if you don't trust the other apps.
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

Admin endpoints need a signed-in session, or HTTP Basic auth (`curl -u admin`, which asks for the password):

| Method | Path | |
|---|---|---|
| GET / DELETE | `/api/admin/results` | all results with every field / delete all |
| POST | `/api/admin/settings` | `hidden=a,b&duration=10&streams=5` |
| POST | `/api/admin/password` | `current=..&new=..` |
| GET / POST / DELETE | `/api/admin/cert` | view / upload PEM / revert to self-signed |
| POST | `/api/admin/cert/selfsigned` | `names=host,10.0.0.5,...` |
