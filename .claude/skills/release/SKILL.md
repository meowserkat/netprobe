---
name: release
description: Prepare a netprobe release - raise the version, update the changelog, test and open a pull request
disable-model-invocation: true
---

Merging to `main` publishes the release, so stop once the pull request is open. Never merge it.

1. Start from an up-to-date `main` with the changes on a branch. If `CHANGELOG.md` has nothing under
   `[Unreleased]`, say so and stop.
2. Raise the patch version in `Cargo.toml` and in the `netprobe` entry of `Cargo.lock`.
3. In `CHANGELOG.md`, add `## [X.Y.Z] - <today>` below `## [Unreleased]`. At the end of the file, point
   `[Unreleased]` at `netprobe-vX.Y.Z...HEAD` and add
   `[X.Y.Z]: https://github.com/meowserkat/netprobe/compare/netprobe-v<old>...netprobe-vX.Y.Z`.
4. Run `cargo test --locked`. Stop if it fails.
5. Commit, push the branch and open a pull request that says merging publishes X.Y.Z.
6. Report the pull request's checks. The version tag is created by GitHub; add none by hand.
