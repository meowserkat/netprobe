# netprobe handoff

> Moved to `meowserkat/netprobe`. The project is now the repository root; paths below that start with `netprobe/` and the `claude-projects` repo line are from before the move.

Written 2026-12-26 from the "Speedtest - Self Hosted" project, for version 0.0.15. [README.md](README.md) covers
install, settings and the API, and [CHANGELOG.md](CHANGELOG.md) covers every version. This file covers why things
are the way they are, and what's left.

**Goal:** a self-hosted speed test and packet loss server for an internal network, as one Rust program with nothing
else to install. Windows 10/11 is the main target; Ubuntu, other Linux and Docker should keep working.
**Repo:** `meowserkat/claude-projects`, folder `netprobe/`.

## Current status

- **0.0.15 is released** (2026-12-25) and on `main`. No netprobe pull requests are open.
- Downloads: [netprobe-latest](https://github.com/meowserkat/netprobe/releases/tag/netprobe-latest)
  (the repo is public, so no sign-in is needed). 0.0.15 is the same program as 0.0.14; only the Windows installer became a zip.
- GitHub Actions passes on Windows and Ubuntu: unit tests, then a real install, update, crash restart and uninstall.
- The Windows release contains OpenSSL 3.6.5, the newest 3.6 release on 2026-12-26.
- **Installed on your PC:** updated from 0.0.14 to 0.0.15 on 2026-12-26. The service, pages, a download and the UDP
  echo work from that PC, and the settings and certificate were kept.
- **Not confirmed:**
  - On your PC: signing in to the admin page and the saved results after the update, and access from another computer.
  - The Docker image. There is no record of it ever being built.
  - Why the share link once vanished after a test (0.0.7). It was never reproduced. Since 0.0.8 the page shows the
    reason and a **Try again** button if saving fails.
- The pages have no automated browser tests. They were checked in Chromium on Linux when they changed.

## Architecture decisions

| Decision | Why / what to keep in mind |
|---|---|
| Rust standard library only, plus OpenSSL called directly | No crates. The OpenSSL bindings are in `src/tls.rs`, and Windows API calls are also declared by hand. |
| OpenSSL and the Windows C runtime are linked statically | The program runs on a PC with nothing installed. OpenSSL fixes arrive only by updating OpenSSL on the build machine and releasing again. |
| Port 9000 for HTTPS, 9001 for the UDP echo | Plain HTTP on 9000 redirects to HTTPS. |
| Self-signed certificates last 47 days and renew the day before they expire | No restart needed, but browsers warn again after each renewal. Uploaded certificates are never touched. |
| No Let's Encrypt | It needs a public domain name. You decided against it on 2026-11-08. |
| Pages are plain HTML, CSS and JavaScript built into the program | Evil Charts and Board UI are React libraries, so their look was recreated instead of using their code. Nothing loads from the internet. |
| At most 5 browser streams | Browsers open 6 connections per server. The sixth is kept for measuring latency; without it, latency under load reads far too high. |
| Browser loss uses HTTPS probes; `netprobe client` uses UDP | Browsers can't send plain UDP, and TCP hides lost packets. |
| Results are encrypted in `results.enc`, with the key in `results.key` | This protects a copied results file, not a copy of the whole data folder. Versions before 0.0.14 can't read it. |
| One admin user, password hashed with scrypt | Each check uses 128 MB for a moment. Sign-in locks for 15 minutes after 8 wrong passwords. |
| No link to `/admin` on the speed test page | The address still works. |
| Shared result links show only measurements and time | IP address, computer name and browser are for the admin only. |
| The service runs under its own limited account | `NT SERVICE\netprobe` on Windows, `netprobe` on Ubuntu. |
| Limits: 1,024 connections, 128 per address, 60 saved results per address in 10 minutes | Added after the 0.0.13 security review. Everyone behind one NAT or proxy shares an address. |

## Making a release

1. Raise the patch version in `Cargo.toml` and `Cargo.lock`, and add a `CHANGELOG.md` entry with its link at the end of
   the file.
2. Open a pull request. GitHub builds and tests both installers.
3. Merge it. GitHub publishes the release and creates the version tag; no manual tag is needed.

- To build on your PC: `powershell -ExecutionPolicy Bypass -File .\build-release.ps1` in `netprobe/`.
- Release file names never change. Never include `data/`. Ship every `.exe` inside a zip.
- The test scripts in `installer/` remove netprobe and its data. Never run them on a PC you use.

## Next steps

1. **Done 2026-12-26:** install 0.0.15 on your PC. Still to check: sign in at `/admin`, look at the Results tab, and
   run a test from another computer.
2. Upload a trusted certificate, if you have one, to stop the browser warnings.
3. **Done 2026-12-26:** add the version tags `netprobe-v0.0.12` and `netprobe-v0.0.13`. Every version from 0.0.12 on has one.
4. **On hold:** build and test the Docker image. Your PC has no Docker. GitHub Actions could do it instead, because its
   Ubuntu machines include Docker.
5. **Done 2026-12-26:** fix the version links at the end of `CHANGELOG.md`. Versions before 0.0.11 have no link, because
   they were never in this repo.

**Ideas, not agreed:** sign the Windows installer so SmartScreen stops warning; measure real packet loss in the
browser with WebRTC, which is hard without crates.

## Files

Paths are from the root of the repo. netprobe began in this project, so every file in `netprobe/` was created here.
**Since 0.0.11** shows what changed after the first version in the repo (pull request 6). No files were deleted.

| Path | Since 0.0.11 |
|---|---|
| `.github/workflows/netprobe-release.yml` | **New** |
| `README.md` | Changed (shared by all projects; only the netprobe line is ours) |
| `netprobe/.cargo/config.toml` | Unchanged |
| `netprobe/.gitignore` | Unchanged |
| `netprobe/CHANGELOG.md` | Changed |
| `netprobe/Cargo.lock` | Changed |
| `netprobe/Cargo.toml` | Changed |
| `netprobe/Dockerfile` | Unchanged |
| `netprobe/README.md` | Changed |
| `netprobe/build-release.ps1` | Changed |
| `netprobe/build-release.sh` | Changed |
| `netprobe/build.rs` | Changed |
| `netprobe/installer/ubuntu/build-deb.sh` | **New** |
| `netprobe/installer/ubuntu/debian/config` | **New** |
| `netprobe/installer/ubuntu/debian/copyright` | **New** |
| `netprobe/installer/ubuntu/debian/netprobe.service` | **New** |
| `netprobe/installer/ubuntu/debian/postinst` | **New** |
| `netprobe/installer/ubuntu/debian/postrm` | **New** |
| `netprobe/installer/ubuntu/debian/preinst` | **New** |
| `netprobe/installer/ubuntu/debian/prerm` | **New** |
| `netprobe/installer/ubuntu/debian/templates` | **New** |
| `netprobe/installer/ubuntu/debian/ufw-profile` | **New** |
| `netprobe/installer/ubuntu/test-deb.sh` | **New** |
| `netprobe/installer/windows/netprobe.nsi` | **New** |
| `netprobe/installer/windows/test-setup.ps1` | **New** |
| `netprobe/netprobe.service` | Changed |
| `netprobe/src/auth.rs` | Changed |
| `netprobe/src/certs.rs` | Changed |
| `netprobe/src/hostname.rs` | Changed |
| `netprobe/src/http.rs` | Changed |
| `netprobe/src/limits.rs` | **New** |
| `netprobe/src/log.rs` | Changed |
| `netprobe/src/main.rs` | Changed |
| `netprobe/src/store.rs` | Changed |
| `netprobe/src/tls.rs` | Changed |
| `netprobe/src/udp.rs` | Changed |
| `netprobe/src/winacl.rs` | **New** |
| `netprobe/src/winsvc.rs` | **New** |
| `netprobe/static/admin.html` | Changed |
| `netprobe/static/charts.js` | **New** |
| `netprobe/static/index.html` | Changed |
| `netprobe/static/login.html` | Changed |
| `netprobe/static/result.html` | Changed |
| `netprobe/static/ui.css` | **New** |
| `netprobe/HANDOFF.md` | **New** |
