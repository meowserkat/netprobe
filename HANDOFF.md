# netprobe handoff

Updated 2026-12-27, for version 0.0.16. [README.md](README.md) covers install, settings and the API, and
[CHANGELOG.md](CHANGELOG.md) covers every version. This file covers why things are the way they are, and what's left.

**Goal:** a self-hosted speed test and packet loss server for an internal network, as one Rust program with nothing
else to install. Windows 10/11 is the main target; Ubuntu, other Linux and Docker should keep working.
**Repo:** [meowserkat/netprobe](https://github.com/meowserkat/netprobe) (public). It was the `netprobe/` folder of
`meowserkat/claude-projects` up to 0.0.15; that repository has since been deleted.

## Current status

- **0.0.16 is released** (2026-12-27) and on `main`. It fixes the 13 findings of a code audit.
- Downloads: [netprobe-latest](https://github.com/meowserkat/netprobe/releases/tag/netprobe-latest), no sign-in needed.
- GitHub Actions passed on Windows and Ubuntu: unit tests, then the installer tests.
- **Installed on your PC:** a fresh install of 0.0.16 on 2026-12-27, and a speed test in your browser worked. The
  earlier install and its data folder were no longer on the PC, so old results and settings were not carried over.
- **Not confirmed:**
  - Signing in to the admin page on the new install, and access from another computer.
  - The Docker image. There is no record of it ever being built.
  - Why the share link once vanished after a test (0.0.7). It was never reproduced. Since 0.0.8 the page shows the
    reason and a **Try again** button if saving fails.
- The pages have no automated browser tests.

## Architecture decisions

| Decision | Why / what to keep in mind |
|---|---|
| Rust standard library only, plus OpenSSL called directly | No crates. The OpenSSL bindings are in `src/tls.rs`, and Windows API calls are also declared by hand. |
| OpenSSL and the Windows C runtime are linked statically | The program runs on a PC with nothing installed. OpenSSL fixes arrive only by updating OpenSSL on the build machine and releasing again. |
| Port 9000 for HTTPS, 9001 for the UDP echo | Plain HTTP on 9000 redirects to HTTPS. Listens on IPv4 only, but holds the port on IPv6 (`src/port.rs`) so no other local program can pose as netprobe there. |
| Self-signed certificates last 47 days and renew the day before they expire | No restart needed and the key stays the same, but browsers warn again after each renewal. Uploaded certificates are never touched. |
| No Let's Encrypt | It needs a public domain name. You decided against it on 2026-11-08. |
| Pages are plain HTML, CSS and JavaScript built into the program | Evil Charts and Board UI are React libraries, so their look was recreated instead of using their code. Nothing loads from the internet. |
| At most 5 browser streams | Browsers open 6 connections per server. The sixth is kept for measuring latency; without it, latency under load reads far too high. |
| Browser loss uses HTTPS probes; `netprobe client` uses UDP | Browsers can't send plain UDP, and TCP hides lost packets. |
| Results are encrypted in `results.enc`, with the key in `results.key` | This protects a copied results file, not a copy of the whole data folder. Versions before 0.0.14 can't read it. |
| One admin user, password hashed with scrypt | Each check uses 128 MB for a moment. Sign-in locks for 15 minutes after 8 wrong passwords. |
| No link to `/admin` on the speed test page | The address still works. |
| Shared result links show only measurements and time | IP address, computer name and browser are for the admin only. |
| The service runs under its own limited account | `NT SERVICE\netprobe` on Windows, `netprobe` on Ubuntu. |
| Limits: 1,024 connections, 128 per address, 60 saved results per address in 10 minutes and 500 in a day | Added after the 0.0.13 security review. When all connections are taken, the address with the most loses its oldest. Everyone behind one NAT shares an address; `--trusted-proxy` avoids that for a reverse proxy. |

## Making a release

1. Raise the patch version in `Cargo.toml` and `Cargo.lock`, and add a `CHANGELOG.md` entry with its link at the end of
   the file.
2. Open a pull request. GitHub builds and tests both installers.
3. Merge it. GitHub publishes the release and creates the version tag; no manual tag is needed.

- To build on your PC: `powershell -ExecutionPolicy Bypass -File .\build-release.ps1` in the repo folder.
- Release file names never change. Never include `data/`. Ship every `.exe` inside a zip.
- The test scripts in `installer/` remove netprobe and its data. Never run them on a PC you use.

## Next steps

1. Sign in at `/admin` and look at the Results tab, then run a test from another computer.
2. Upload a trusted certificate, if you have one, to stop the browser warnings.
3. **On hold:** build and test the Docker image. Your PC has no Docker. GitHub Actions could do it instead, because its
   Ubuntu machines include Docker.

**Ideas, not agreed:** sign the Windows installer so SmartScreen stops warning; measure real packet loss in the
browser with WebRTC, which is hard without crates.
