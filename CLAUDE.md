# netprobe

Self-hosted speed test and packet loss server. Read [HANDOFF.md](HANDOFF.md) for the design decisions.

- Rust standard library only, plus OpenSSL called directly. Add no crates.
- Pages in `static/` are plain HTML, CSS and JavaScript built into the program. Load nothing from the internet.
- Test: `cargo test --locked`.
- Never run the scripts `installer/*/test-*`: they remove netprobe and its data.
- A test server must not use ports 9000/9001 (the installed service does). Use `--listen`, `--udp` and a
  temporary `--data-dir`.
- Raising the version in `Cargo.toml` publishes a release when merged to `main`. Use `/release`.
- The repository is public: commit no computer names, network addresses or anything from `data/`.
