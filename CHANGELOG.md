# Changelog

All notable changes to netprobe are recorded here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.0.17] - 2026-12-31

### Added
- The certificate's SHA-256 fingerprint, in the log and on the Certificate tab, to compare with the one the browser shows.
- `--trusted-proxy IP`: behind that reverse proxy, limits and results use the visitor's address from `X-Forwarded-For`.
- `serve` takes the first admin password from the environment variable `NETPROBE_ADMIN_PASSWORD`.

### Changed
- A saved admin password is never replaced by `--admin-password`, which used to undo a newer one at every start. Use `reset-password` for that.
- `--admin-password` and `reset-password --password` still work but warn: other users of the computer can read a command line.
- Self-signed certificates keep their key when they renew.
- An admin session works only from the address that signed in. You sign in once more after this update.
- One address can save 500 results in a day, besides 60 in 10 minutes.
- On Windows, netprobe doesn't start with a data folder that belongs to another user, and new data folders are open only to the account that runs netprobe.
- netprobe doesn't start when another program has its port on the computer's IPv6 addresses.
- With an uploaded or `--cert` certificate, browsers are told to use only `https://` for netprobe's name for 7 days. See the README if other web apps share the name.
- Links on the server itself use `127.0.0.1` instead of `localhost`.
- Building the setup program needs NSIS 3.11 or newer.
- Building on Windows no longer looks for OpenSSL in `C:\OpenSSL-Win64`, a folder that any user can create. Set `OPENSSL_DIR` if yours is there.
- Requests with unclear headers are refused: more than one length, line ends without a carriage return, or spaces around a header's name.

### Security
- Signing in while the password is being changed no longer leaves a session open, and a change on the admin page can't undo `reset-password`. Changing the password also replaces the session of the browser that did it.
- A request body on a GET, HEAD or DELETE request is refused instead of being read as the next request.
- Certificate and settings changes check the sign-in again once the whole request has arrived.
- Another web app on the same name can't replace the sign-in cookie, or use a copy of it from another address.
- When all connections are taken, the address with the most gives one up, so a few addresses can't keep everyone out.
- One client can no longer use up the UDP test's sessions, the name lookups or the password checks, and looking up a result no longer reads the whole file.
- Control characters are removed from log lines, and requests without a sign-in can't flood the log.
- OpenSSL no longer loads its settings file, which on some builds another user could have created.
- Private files on Windows can't be opened by others in the moment before their permissions are set.
- The Windows installer checks the data folder before it creates the service.
- Deleting the data while uninstalling no longer follows links in the folder, which could delete files elsewhere.
- On Windows, no other program can take over netprobe's ports on a single address such as 127.0.0.1.
- The Windows installer doesn't use a data folder that holds files from another user, and the folder can't be swapped while it is checked.
- For IPv6, sign-in attempts, connections, saved results and UDP tests are also limited for a whole /48 network, so having many /64 networks no longer helps.
- The CSV export also protects against formulas after a semicolon.

## [0.0.16] - 2026-12-27

### Fixed
- The admin page and its CSV export include every saved result, not only the newest 10,000.
- Probe loss no longer reads high on slow links, where probes used to queue in the browser.
- A test no longer hangs when the network drops during download or upload.
- A result saved after a power cut is no longer lost along with the half-written one before it.
- `netprobe client` accepts IPv6 addresses.

### Changed
- `--admin-password` needs at least 8 characters, like every other way of setting the password. netprobe doesn't start with a shorter one.
- Looking up results reads the file line by line, and each reply's headers are sent in one write.

### Security
- The 20-second limit on request headers now also stops a client that sends them one short line at a time.

## [0.0.15] - 2026-12-25

### Changed
- The Windows setup program is published as `netprobe-setup.zip` instead of `netprobe-setup.exe`, for computers that block `.exe` downloads. Extract it and open `netprobe-setup.exe`.

## [0.0.14] - 2026-12-25

### Added
- Setup program for Windows 10/11 (`netprobe-setup.exe`) and a package for Ubuntu 22.04 and newer (`netprobe-ubuntu.deb`). Both install netprobe as a service that starts with the computer and restarts after a crash, ask for the admin password on the first install, and keep the password, certificates, settings and results when you update.
- The service has its own account without administrator rights. On Windows its log is `C:\ProgramData\netprobe\netprobe.log`.
- `reset-password --password-stdin`, for scripts: the password isn't visible on a command line.
- Installers are built and tested on Windows and Ubuntu for every change, and published on GitHub for every version.

### Changed
- Self-signed certificates are valid for 47 days, the limit for public certificates from March 2029, and netprobe replaces them the day before they expire. It keeps the names and needs no restart. The 825-day certificates of older versions are replaced at the first start. Uploaded certificates and `--cert` files are never touched.
- The speed test page no longer links to the admin page. Open `/admin` yourself.
- A new admin password from `netprobe reset-password` works right away, without a restart, and signs everyone out.

### Security
- Admin passwords are hashed with scrypt, using 128 MB of memory for each guess, instead of PBKDF2. An existing password keeps working, and its hash is replaced the next time you sign in.
- Saved results are encrypted (AES-256-GCM) in `results.enc`; the key is in `results.key`. Existing results are encrypted at the first start and the readable `results.jsonl` is deleted. Older versions can't read the new file.
- New data folders can be opened only by the account that runs netprobe.
- Running as a service, netprobe never writes a generated password to a log. Until a password is set nobody can sign in. The old admin token is no longer logged when it becomes the password.

## [0.0.13] - 2026-12-24

### Security
- Nobody can crash netprobe or use up its memory without signing in any more. Connections are limited to 1,024 in total and 128 per address, running out of threads no longer ends the program, and headers and form bodies are limited while they are being read.
- One UDP packet with a forged sender can no longer make the packet loss echo answer itself, or another netprobe server, forever. The echo also remembers at most 100,000 test runs at a time. Older `netprobe client` versions keep working.
- Requests that change something are refused when a browser sends them from another web site, or from another app on the same host. Before, another app on the same host could replace the certificate while you were signed in.
- The sign-in lockout now holds when many passwords are tried at the same moment, and it also covers the current password on the Account tab. IPv6 addresses are counted per /64 network.
- The admin CSV export no longer lets a visitor's browser name run as a formula in Excel.
- On Windows, the password file, private keys and saved results can be opened only by the account that runs netprobe, SYSTEM and Administrators. Existing files are corrected at the next start. On Linux, saved results are now private too.

### Changed
- Each address can save up to 60 results in 10 minutes, and saving stops when `results.jsonl` reaches 32 MB (tens of thousands of results). Export and clear the results to continue.
- Web pages on other sites can no longer read netprobe's API from a visitor's browser. Scripts and tools such as curl are not affected.

## [0.0.12] - 2026-12-24

### Changed
- New look on every page (speed test, shared result, admin and sign-in), in light and dark modes. The card layout follows Board UI and the charts follow Evil Charts. Both looks are recreated in plain CSS and JavaScript, so there is still nothing extra to install and nothing is loaded from the internet.
- The gauge and the live chart sit side by side, with the test options under the gauge. The gauge has a glowing arc that moves smoothly.
- The live chart shows latency in its own panel under the speed, instead of as dots on a second scale. It now includes idle pings, so you can see latency rise when the test starts.
- Point at a chart, tap it or use the arrow keys to read exact values.
- Download, Upload, Ping, Jitter and Probe loss each have a small chart of the current test. Lost probes show in red.
- The latency distribution marks the median.
- The packet loss explanation moved behind an (i) icon.
- Styles and charts shared by all pages are now served from `/ui.css` and `/charts.js`.

### Added
- Admin Results tab: a chart of the latest 60 tests with the computer name for each, and small trend charts under the median figures.

### Fixed
- Charts redraw when the computer switches between light and dark mode.
- Help text no longer runs off the side of the screen on phones.
- A change of less than half a percent in History shows as 0% instead of a red -0%.

## [0.0.11] - 2026-11-08

### Changed
- Removed the "Sign in to manage results, widgets and certificates." text from the admin sign-in page.

## [0.0.10] - 2026-11-08

### Changed
- New console log format: `2026-11-08 16:27:42.622  INFO message`. 24-hour local time (the computer's own time zone) with milliseconds; no time zone shown.
- In a terminal the timestamp is grey and the level is coloured: INFO green, WARN yellow, ERROR red. Colours are turned off automatically when output goes to a file or service log, or when `NO_COLOR` is set. Windows 10/11 consoles are switched into colour mode automatically.
- Startup messages reworded and ordered: version, data folder (full path), generated admin password, TLS certificate and its expiry date, speed test page, admin panel, packet loss echo.
- Problems are logged as WARN (failed saves, sign-in lockouts, unusable uploaded certificate, deleted results) and fatal startup errors as ERROR.
- Certificate expiry is shown as a date (2029-02-10) instead of a GMT timestamp.
- `NETPROBE_DEBUG=1` debug lines use the same format.

## [0.0.9] - 2026-11-08

### Changed
- Result ID card is now a single compact row (about half the height): label, ID, link and smaller Copy link / Open buttons. On phones it wraps to two rows.
- The card's help text ("Give this ID to your IT admin…") moved into an (i) help icon next to the label, matching the Connection Grade widget.
- "Result not saved" message is shorter, on one line.

### Fixed
- Help tooltips no longer get cut off when placed inside a single-line label.

## [0.0.8] - 2026-11-08

### Fixed
- The result ID and share link could fail to appear after a test with no explanation: if saving the result failed for any reason, the page silently showed nothing. It now shows "Result not saved" with the reason and a **Try again** button.

### Changed
- Your last result ID and link stay on the page: after a reload it shows as "Your last result" with its date. During a new test it stays visible, dimmed, as "Previous result", until the new ID replaces it.
- Saving a result times out after 15 seconds instead of waiting indefinitely.
- The server logs failed saves (`result: could not save result from ...`). Setting `NETPROBE_DEBUG=1` also logs connections that end with an error.

## [0.0.7] - 2026-11-08

### Changed
- "Latency under load" widget renamed **Connection Grade**; the "bufferbloat grade" caption under the letter is gone.
- The widget's explanation moved into an (i) help icon next to the title: it opens on hover or keyboard focus, and on tap on touch screens (tap elsewhere or press Esc to close). It also says what A+ and F mean.
- The "+N ms under load" tag only appears once there's a result.
- Admin Widgets tab lists it as "Connection grade".

## [0.0.6] - 2026-11-08

### Added
- Admin sign-in page with username (`admin`) and password, replacing the admin token. Sessions use a secure, HttpOnly cookie and last 12 hours from last use; Sign out button.
- The password is stored as a PBKDF2-SHA256 hash in `data/admin-password`. It's printed once when first created; `--admin-password` sets it; `netprobe reset-password` makes a new one. Change it from the admin page.
- Sign-in locks for 15 minutes after 8 wrong passwords from one IP address.
- Result IDs: every test gets an ID like `K7Q2-M9XD`, shown to the user with a link to copy.
- Share page at `/r/<id>` with download, upload, latency (idle and under load), jitter, packet loss and timestamp. It never shows the IP address, computer name or browser.
- Admin Results tab: all results with time, ID, computer name, IP address, every measurement and browser; search by ID, computer name or IP; detail view; summary figures; CSV export.
- Computer name of each tester, found from their IP by reverse DNS and, failing that, a NetBIOS name query. Looked up in the background when the page loads, and cached for an hour.
- More recorded figures: minimum and p90 ping, peak download/upload, data transferred, test duration, TLS version, browser.
- Admin Widgets tab: show or hide each main-page widget and set the default duration and streams. Every figure is still measured and recorded when its widget is hidden.
- Admin can generate a new self-signed certificate for chosen hostnames and IP addresses.
- `X-Frame-Options: DENY` on all pages.

### Changed
- Results are always saved (the "Save to history" checkbox is gone), so the admin sees every test.
- Public history no longer includes IP addresses; your own results are marked and link to their share pages.
- Clearing the history moved to the admin page (`DELETE /api/admin/results`).
- Admin API uses the sign-in session or HTTP Basic auth instead of a bearer token.
- `--admin-token` is replaced by `--admin-password` (the old flag still works).

### Removed
- `data/admin-token`; it's converted into the admin password on first start.

## [0.0.5] - 2026-11-08

### Changed
- OpenSSL is now linked statically, so the release binary runs on machines with nothing installed. Linux binaries depend only on the C library that's part of every system.
- Windows builds link the C runtime statically (`.cargo/config.toml`), so the Visual C++ Redistributable isn't needed either.
- `build.rs` now handles all OpenSSL linking and stops with a clear message if static libraries aren't found. `NETPROBE_DYNAMIC_OPENSSL=1` restores shared linking.
- Docker runtime image no longer installs OpenSSL.

### Added
- `build-release.ps1` (Windows) and `build-release.sh` (Linux/macOS): build, check that no extra libraries are needed, and package to `dist/` under fixed names.
- README sections on running on another machine and building a release.

## [0.0.4] - 2026-11-07

### Changed
- The first-start self-signed certificate is now generated inside netprobe through the OpenSSL library, so the `openssl` command no longer has to be on PATH. On Windows this removes the PATH setup step.
- Self-signed certificates now include Basic Constraints (CA:FALSE), Key Usage and Extended Key Usage (server authentication).
- Requires OpenSSL 3.0 or newer.

### Removed
- PATH setup step from the Windows instructions.

## [0.0.3] - 2026-11-07

### Fixed
- Builds on Windows. Unix-only file permissions and socket handles are now platform-specific.
- Admin token is generated with OpenSSL's random generator instead of `/dev/urandom`, which Windows doesn't have.

### Added
- `build.rs` finds OpenSSL automatically: `OPENSSL_LIB_DIR`, `OPENSSL_DIR`, the standard Windows install folder (`C:\Program Files\OpenSSL-Win64`) and Homebrew on macOS.
- Clearer startup error when the `openssl` command isn't available to create the self-signed certificate.
- Windows build instructions in the README.

### Changed
- Releases are packaged as `netprobe.zip` with a fixed folder and file names, so each one can be unzipped over the previous version. The `data/` folder is never included.
- Self-signed certificate hostname taken from `COMPUTERNAME`/`HOSTNAME` as well as `/etc/hostname`.

## [0.0.2] - 2026-11-07

### Added
- HTTPS on port 9000 (TLS 1.2+, TLS 1.3 preferred) via the system OpenSSL library; no crate dependencies.
- Self-signed certificate generated on first start (`openssl` CLI) when no certificate is configured.
- `--cert` / `--key` flags to start with an existing certificate.
- Admin page (`/admin`) protected by a bearer token (generated on first start, saved to `data/admin-token`, or set with `--admin-token`).
- Certificate upload from the admin page: separate cert/chain and key files or one combined PEM, validated against the key and hot-swapped with no restart. Revert-to-self-signed button.
- Plain `http://` requests to the HTTPS port are redirected to `https://`.
- Saved test history (`data/results.jsonl`) with `GET/POST /api/results`; admin can clear it.
- `--data-dir` (default `./data`) and `--version`.
- New web UI drawing on several public speed tests:
  - speedtest.net: GO button and non-linear needle gauge (0 to 10 Gbps)
  - fast.com: large single readout, optional auto-start
  - speedof.me: live throughput timeline with latency samples
  - Cloudflare: latency under load, bufferbloat grade, "good enough for" ratings, idle latency histogram
  - testmy.net: shared history table, "only my IP" filter, latest-vs-average comparison, CSV export
  - Mbps / MB/s unit toggle; settings remembered per browser.

### Changed
- Default ports: HTTPS 9000/tcp (was HTTP 8080), UDP echo 9001/udp (was 8081); `--http` replaced by `--listen`.
- `netprobe client` defaults to port 9001.
- Browser streams capped at 5 (was up to 16). Browsers allow only 6 connections per server, so higher values left latency probes queued behind transfers and reported false bufferbloat.
- Docker image now Debian-based with libssl and a `/data` volume; systemd unit uses `StateDirectory=netprobe`.

## [0.0.1] - 2026-11-07

### Added
- Std-only Rust server: web UI and HTTP speed-test endpoints (`/download`, `/upload`, `/ping`, `/api/info`, `/healthz`).
- Browser tests: idle latency/jitter, multi-stream download and upload, loaded latency, HTTP probe loss.
- UDP echo responder and `netprobe client` for true packet loss with upstream/downstream split, RTT percentiles, jitter, reordering and duplicates.
- `Expect: 100-continue` support for uploads.
- Dockerfile, systemd unit, README.

[Unreleased]: https://github.com/meowserkat/netprobe/compare/netprobe-v0.0.17...HEAD
[0.0.17]: https://github.com/meowserkat/netprobe/compare/netprobe-v0.0.16...netprobe-v0.0.17
[0.0.16]: https://github.com/meowserkat/netprobe/compare/netprobe-v0.0.15...netprobe-v0.0.16
[0.0.15]: https://github.com/meowserkat/netprobe/compare/netprobe-v0.0.14...netprobe-v0.0.15
[0.0.14]: https://github.com/meowserkat/netprobe/compare/f1f603a...netprobe-v0.0.14
[0.0.13]: https://github.com/meowserkat/netprobe/compare/b36f205...f1f603a
[0.0.12]: https://github.com/meowserkat/netprobe/compare/8345384...b36f205
[0.0.11]: https://github.com/meowserkat/netprobe/tree/8345384
