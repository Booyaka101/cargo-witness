<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/banner-light.svg">
    <img alt="cargo-witness: Diff crates.io artifacts against their exact git commit to catch supply-chain attacks. CLI, daemon, and Action." src=".github/assets/banner-light.svg" width="100%">
  </picture>
</p>

<p align="center">
  <a href="#quick-start"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/assets/btn-1-dark.svg"><source media="(prefers-color-scheme: light)" srcset=".github/assets/btn-1-light.svg"><img alt="Quick Start" src=".github/assets/btn-1-light.svg" height="34"></picture></a>
  &nbsp;
  <a href="https://github.com/Booyaka101/cargo-witness/releases/latest"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/assets/btn-2-dark.svg"><source media="(prefers-color-scheme: light)" srcset=".github/assets/btn-2-light.svg"><img alt="Release v1.8.0" src=".github/assets/btn-2-light.svg" height="34"></picture></a>
  &nbsp;
  <a href="https://www.npmjs.com/package/cargo-witness"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/assets/btn-3-dark.svg"><source media="(prefers-color-scheme: light)" srcset=".github/assets/btn-3-light.svg"><img alt="npm package" src=".github/assets/btn-3-light.svg" height="34"></picture></a>
</p>

<p align="center">
  <a href="https://github.com/Booyaka101/cargo-witness/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/Booyaka101/cargo-witness/ci.yml?branch=master&style=flat-square&label=CI&labelColor=181816&color=1f6f4a"></a>
  <a href="https://github.com/Booyaka101/cargo-witness/actions/workflows/guards.yml"><img alt="Guards" src="https://img.shields.io/github/actions/workflow/status/Booyaka101/cargo-witness/guards.yml?branch=master&style=flat-square&label=GUARDS&labelColor=181816&color=1f6f4a"></a>
  <a href="https://www.npmjs.com/package/cargo-witness"><img alt="npm version" src="https://img.shields.io/npm/v/cargo-witness?style=flat-square&label=NPM&labelColor=181816&color=c24d2c"></a>
  <a href="https://github.com/Booyaka101/cargo-witness/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/Booyaka101/cargo-witness?style=flat-square&label=RELEASE&labelColor=181816&color=c24d2c"></a>
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/LICENSE-MIT-5c5a54?style=flat-square&labelColor=181816"></a>
</p>

<p align="center">
  <a href="#detections">Detections</a>&nbsp;&middot;&nbsp;<a href="#quick-start">Quick Start</a>&nbsp;&middot;&nbsp;<a href="#pipeline">Pipeline</a>&nbsp;&middot;&nbsp;<a href="#publish-age-gate">Publish-Age Gate</a>&nbsp;&middot;&nbsp;<a href="#github-action">GitHub Action</a>&nbsp;&middot;&nbsp;<a href="#telemetry">Telemetry</a>&nbsp;&middot;&nbsp;<a href="#reference">Reference</a>
</p>

`cargo-witness` downloads the exact `.crate` artifact that Cargo installs from `static.crates.io`, extracts it, and compares it against the **precise git commit the artifact was published from**, read from the `.cargo_vcs_info.json` embedded in every modern crate (falling back to git-tag resolution for older ones). The headline detection is **`BUILD_RS_INJECTED`**: a `build.rs` file present in the published crate but absent from the git source, the exact pattern of the *onering* supply-chain attack (June 10, 2026), where a malicious build script was slipped into the published artifact without ever appearing in the public repository.

Developers audit source on GitHub, but `cargo build` runs the artifact from crates.io, which is a separate upload. An attacker with a publish token can inject a `build.rs` or dependency into the artifact that never touches the repo. `cargo-witness` compares what actually runs on your machine against what you reviewed.

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/screenshot-scan.png" alt="cargo-witness scanning a lockfile that pins the withdrawn arrayref 0.3.10" width="100%">
      <br><sub>Scanning a lockfile pinning withdrawn <code>arrayref@0.3.10</code> (live crates.io, 2026-08-20)</sub>
    </td>
    <td width="50%" valign="top">
      <img src="docs/screenshot-diff-dep.png" alt="DEP_INJECTED on the arrayref-shaped injection, reconstructed in an offline fixture" width="100%">
      <br><sub><code>DEP_INJECTED</code> on the arrayref-shaped injection (offline fixture; real 0.3.10 is deleted)</sub>
    </td>
  </tr>
</table>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/demo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/demo-light.svg">
    <img alt="cargo-witness terminal replay" src=".github/assets/demo-light.svg" width="100%">
  </picture>
</p>

## Detections

| Flag | Severity | Meaning |
|------|----------|---------|
| **`BUILD_RS_INJECTED`** | high | `build.rs` in the published crate, absent from git (the *onering* pattern). |
| **`DEP_INJECTED`** | high | A dependency declared in the published crate's `Cargo.toml` but absent from the git manifest (the *arrayref* pattern: one added `proc-macro1` line, source untouched). Compared by crate name across every dependency table, with workspace inheritance and renames resolved. |
| **`BUILD_RS_MODIFIED`** | high | `build.rs` present in both, but the published content differs from the git source (newline-normalised). |
| **`BUILD_INPUT_DRIFT`** | high | A non-Rust build or include input (`.c`, `.h`, `.s`/`.S`, `.sh`, `.ps1`, `.py`, or `include_bytes!`/`include_str!` payload) reachable from `build.rs`, `Cargo.toml` build fields, or Rust source is absent or modified relative to git. |
| **`MANIFEST_DRIFT`** | high | Security-relevant `Cargo.toml` drift between published artifact and git: `[package].build`, `[lib].proc-macro`, `[package].links`, or dependency source changes (`git`/`path`/`registry`). |
| **`BINARY_NOT_IN_GIT`** | high | A precompiled `.so/.dll/.exe/.dylib/.wasm` shipped in the artifact but not in source. |
| **`TRUSTPUB_DOWNGRADE`** | high | A prior non-yanked version used crates.io OIDC Trusted Publishing (GitHub or GitLab), but this version dropped back to a manual API token. |
| **`TRUSTPUB_REPO_CHANGED`** | high | The crates.io OIDC Trusted Publishing provider or repository changed relative to a prior non-yanked version. |
| **`CHECKSUM_MISMATCH`** | high | The downloaded artifact's sha256 does not match the checksum crates.io recorded (CDN/artifact tampering). |
| **`VERSION_REMOVED`** | high | crates.io no longer serves this version but the crate exists. Deletion is how crates.io responds to a malicious publish (the *arrayref* incident, Aug 20, 2026). |
| **`CRATE_REMOVED`** | high | crates.io no longer serves the crate at all (version and crate both 404). |
| **`MANIFEST_FEATURE_DRIFT`** | medium | `[features]` in the published `Cargo.toml` adds a feature or extends an existing feature's target list compared to git. |
| **`SOURCE_MODIFIED`** | medium | Source file content differs from git (newline-normalised). |
| **`FILE_NOT_IN_GIT`** | medium | Unexpected source file present in the published artifact but absent from git. |
| **`PUBLISH_AGE`** | medium | Opt-in. The lockfile pins a version younger than `--min-publish-age`. Off unless you pass the flag. Needs no git side, so it fires where the divergence lanes cannot. |
| `ASSET_DRIFT` | info | An unreferenced non-Rust build/script file differs from git (not statically linked from `build.rs`). Benign docs/README deltas stay quiet. |
| `VCS_MISMATCH` | info | The self-reported publish commit disagrees with the OIDC-attested commit. |
| `TRUSTED_PUBLISH` | info | Positive signal: published via crates.io Trusted Publishing and verified against the attested commit. |
| `YANKED` | info | The version is yanked on crates.io. |

A `high` or `medium` flag records the package as `SUSPICIOUS` and (interactively) raises a desktop notification. `info` flags are surfaced but do not mark the package suspicious.

### What the manifest lane catches (arrayref inside the attack window)

The August 2026 *arrayref* compromise added one line to the published `Cargo.toml`, with source files untouched:

```diff
# Published Cargo.toml vs. git commit at the same tag/subdirectory
  [dependencies]
+ proc-macro1 = "..."   # DEP_INJECTED (high): absent from git manifest
  quickcheck = "..."
  serde = "..."
```

`VERSION_REMOVED` only fires after crates.io deletes the version (up to 107 minutes later). `DEP_INJECTED` closes that window by comparing dependency **names** declared in the artifact's manifest (across `[dependencies]`, `[build-dependencies]`, `[dev-dependencies]`, and every `[target.<cfg>.*dependencies]` table, resolving `package = "..."` renames to the real crate name) against the git-side manifest at the same resolved commit and subdirectory, with `workspace = true` entries resolved against the repository root's `[workspace.dependencies]`.

<details>
<summary><strong>Manifest lane details, false-positive guardrails, and registry removal context</strong></summary>

Names only, never versions: cargo rewrites the manifest at package time (inlines workspace inheritance, rewrites path deps, reorders keys), which is why a byte diff of `Cargo.toml` would flag nearly every crate and is skipped. Every unknown suppresses the flag rather than guessing: a truncated git tree, a manifest that fails to parse on either side, an unresolvable workspace inheritance, or a git-side manifest that turns out to belong to a different crate (a mis-resolved tag in a multi-crate repo) all suppress instead. `--diff <name> <version>` explains any suppression and prints both dependency sets side by side.

The git-side manifest has to be read as content, not as a tree entry, so this costs one extra blob fetch per crate (cached per repo, ref and path, so workspace siblings and a shared workspace root reuse one fetch). Set `GITHUB_TOKEN` when scanning large lockfiles. If the git host rate-limits mid-scan, the comparison stops for the rest of the run rather than guessing.

#### Registry removal, and the re-check the store exists for

On Aug 20, 2026 the Rust Security Response Team disclosed a [supply chain attack on arrayref](https://blog.rust-lang.org/2026/08/20/supply-chain-attack-on-arrayref/): `arrayref@0.3.10` (86 minutes online), `internment@0.8.7` (90), and `append-only-vec@0.1.9` (107) were republished depending on the typosquat `proc-macro1`, whose `build.rs` downloads and executes a payload **at build time**. crates.io's response was to **delete** the versions. cargo-witness treats that deletion as the signal it is: a lockfile pinning a withdrawn version gets a HIGH `VERSION_REMOVED` / `CRATE_REMOVED` finding and a non-zero exit under the default `--fail-on medium`. Since 1.4.0 the manifest lane catches the injection itself from the artifact-versus-git comparison alone, inside the live window, with no need for the registry to have reacted yet.

A **cold** cargo build does fail when a locked version has vanished from the index, but with an unhelpful error ([rust-lang/cargo#10063](https://github.com/rust-lang/cargo/issues/10063), open since 2021) that never hints the version was pulled as malicious. On a machine that ran `cargo update` inside the attack window, executed the malicious `build.rs`, and still has the `.crate` in `~/.cargo/registry`, **cargo builds on in silence**; the RSRT's own remediation advice is a manual find over that cache. RustSec closed the arrayref malware report ([rustsec/advisory-db#3161](https://github.com/rustsec/advisory-db/issues/3161)) as not planned, so `cargo-audit` users have no advisory to fire on for this incident.

Deletion usually happens *after* the malicious version was fetched. Every scan runs a second, cheap pass over previously-cleared packages still in the lockfile whose metadata is older than 24h (crates.io metadata only, no tarball download, no git-tree fetch) and updates their yanked/removed state. A version withdrawn after cargo-witness cleared it flips to SUSPICIOUS on the next daemon run instead of staying green forever. Disable with `--no-recheck`; rate limits during the re-check keep the previous verdict and retry next run. Alternate (non-crates.io) registry entries are never probed, and only a genuine 404 counts; outages and 5xx stay errors.

</details>

<a name="quick-start"></a>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/divider-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/divider-light.svg">
  <img alt="" src=".github/assets/divider-light.svg" width="100%">
</picture>

## Quick Start

Requires Node **22.22.2+** (Node 22 line), **24.15.0+** (Node 24 line), or **26+**. These are `node-notifier` 12's supported runtimes; older Node 22/24 patch releases are not supported.

Published to npm as [`cargo-witness`](https://www.npmjs.com/package/cargo-witness) with OIDC Trusted Publishing and SLSA build provenance (`gh attestation verify dist/action.js --repo Booyaka101/cargo-witness`):

```bash
# Run directly without cloning:
npx cargo-witness --scan --lock Cargo.lock

# Or run from a checkout:
npm install          # installs deps (better-sqlite3 native build)

# One-time scan of a project's Cargo.lock:
node bin/cargo-witness.js --scan --lock path/to/Cargo.lock

# Nightly daemon (03:00, node-cron); desktop-notifies on any SUSPICIOUS finding:
node bin/cargo-witness.js --daemon --lock path/to/Cargo.lock

# Print all recorded SUSPICIOUS packages as a red table:
node bin/cargo-witness.js --report

# CI mode: scan only packages newly ADDED since --base (default HEAD~1),
# print JSON, exit 1 if any are SUSPICIOUS:
node bin/cargo-witness.js --ci --base origin/main --lock Cargo.lock

# Add a cooldown: flag any pin younger than 7 days (exit 1 if any is):
node bin/cargo-witness.js --scan --min-publish-age "7 days"

# Put cargo's half of that policy in .cargo/config.toml:
node bin/cargo-witness.js --write-cargo-config --min-publish-age "7 days"
```

<details>
<summary><strong>Docker</strong></summary>

```bash
docker build -t cargo-witness .
docker run --rm -v "$PWD:/work" -w /work cargo-witness --scan --lock Cargo.lock
```

A two-stage build (`Dockerfile`) compiles `better-sqlite3` in a builder stage and ships a slim final image; default entrypoint runs the daemon.

</details>

<a name="pipeline"></a>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/divider-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/divider-light.svg">
  <img alt="" src=".github/assets/divider-light.svg" width="100%">
</picture>

## Pipeline

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/pipeline-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/pipeline-light.svg">
    <img alt="cargo-witness 5-stage verification pipeline" src=".github/assets/pipeline-light.svg" width="100%">
  </picture>
</p>

### Verification anchor (attested → self-reported → tag)

cargo-witness compares against the strongest source anchor available, in order:

1. **Attested commit (Trusted Publishing).** If crates.io recorded a Trusted Publishing (OIDC) run for the version, its `trustpub_data.sha` is the commit the CI build actually ran from, and the publisher **cannot forge it**. Such crates show `@<sha>✓` and a `TRUSTED_PUBLISH` signal.
2. **Self-reported commit.** Otherwise, the `git.sha1` + `path_in_vcs` embedded in the crate's `.cargo_vcs_info.json`, the exact commit the publisher recorded at package time (`@<sha>`). If it disagrees with an attested commit, `VCS_MISMATCH`.
3. **Git tag.** For older crates without vcs info, tag formats `v{ver}` / `{ver}` / `{name}-{ver}` / `{name}-v{ver}`.

**Supported git hosts:** **GitHub, GitLab** (incl. self-hosted; paginated tree API), and **Gitea/Forgejo/Codeberg**. Set `GITHUB_TOKEN` / `GITLAB_TOKEN` / `GITEA_TOKEN` to raise rate limits. Unsupported hosts report `NO_GIT_TAG` (not a verdict).

**Workspace-aware:** Most popular crates live in a subdirectory of their repo (e.g. `serde@1.0.197` ships `build.rs` at the crate root, while in git it lives at `serde/build.rs`). cargo-witness locates the crate's true root inside the git tree (anchored on its `Cargo.toml` location and corroborated by matching source files) before comparing, avoiding false positives without hiding a real injection (both cases are covered in `test/differ.test.js`).

<a name="publish-age-gate"></a>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/divider-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/divider-light.svg">
  <img alt="" src=".github/assets/divider-light.svg" width="100%">
</picture>

## The Publish-Age Gate (declining to go first)

`arrayref@0.3.10` was online for 86 minutes. `internment@0.8.7` for 90. `append-only-vec@0.1.9` for 107. Every detection above needs both the published artifact and the git source. A publish-age gate needs neither: it asks only how old the pinned version is, so any threshold at all would have sat all three of those compromises out. It detects nothing. It declines to go first.

```console
$ cargo-witness --scan --min-publish-age "24 hours"
4 registry package(s) in lockfile, 4 not yet checked.
  [clean] arrayref@0.3.9 @f8d0299
  [clean] serde@1.0.197 (git root: serde) @5fa711d
  [SUSPICIOUS !!] geiserx_ts_netstack_smoltcp_socket@0.47.10 (git root: ts_netstack_smoltcp_socket) @4873ee5✓ {TRUSTED_PUBLISH}
  [SUSPICIOUS !!] geiserx_ts_disco_protocol@0.47.10 (git root: ts_disco_protocol) @4873ee5✓ {TRUSTED_PUBLISH}

PUBLISH_AGE (2)
  threshold 24 hours (registry.global-min-publish-age)
  geiserx_ts_netstack_smoltcp_socket@0.47.10
    2m old   clears 2026-09-09 01:43Z
    published 2026-09-08 01:43Z
  geiserx_ts_disco_protocol@0.47.10            2m old   clears 2026-09-09 01:43Z
    published 2026-09-08 01:43Z

  This says nothing about what these crates do. arrayref@0.3.10,
  internment@0.8.7 and append-only-vec@0.1.9 were each deleted within 107
  minutes of publication. Wait, pin an older version, or exempt with
  --min-publish-age-exclude <name>.

Done. 4 package(s) checked, 2 SUSPICIOUS.
Run 'cargo-witness --report' for details.
$ echo $?
1
```

(Real run, 2026-09-08. Both gated crates are published through Trusted Publishing and verified clean against their attested commit. They are two minutes old, and nobody has had time to look.)

![the publish-age gate on a live lockfile: --scan, --report and --diff against real crates.io metadata](docs/screenshot-publish-age.png)

`--min-publish-age` is **off unless you pass it**, and it fails the default `--fail-on medium` (severity `medium`). It needs no git side: scanning `tatara-kube@0.2.595` the same day returned `NO_GIT_TAG` without the flag and `PUBLISH_AGE` with it.

<details>
<summary><strong>RFC 3923 grammar, .cargo/config.toml writer, edge cases, and exemptions</strong></summary>

#### Cargo has this. It gates the other half.

[RFC 3923](https://rust-lang.github.io/rfcs/3923-cargo-min-publish-age.html) is stabilized: [rust-lang/cargo#17335](https://github.com/rust-lang/cargo/pull/17335) merged 2026-08-28 for Rust 1.100, after `-Zmin-publish-age` on nightly from 2026-06-21. What cargo gates is **resolution**. With `resolver.incompatible-publish-age = "deny"` the resolver ignores young versions unless they already exist in `Cargo.lock`, and once recorded in `Cargo.lock`, subsequent resolves keep them. Forced updates with `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow cargo update -p foo` are also preserved in the lockfile. That committed lockfile is what this gate reads.

Nearest neighbour is [cargo-cooldown](https://github.com/dertin/cargo-cooldown), a cargo wrapper that resolves the graph and rewrites fresh versions back to older compatible ones. Its own README points CI and release automation at plain Cargo against committed `Cargo.lock` files.

#### Duration grammar

`N seconds|minutes|hours|days|weeks|months`, singular or plural, at most one space, or `"0"` to disable. Parsed exactly as cargo's `src/util/time_span.rs` parses it, down to a month being 2,629,746 seconds and `" 1 day"`, `"1 day "`, and `"1  second"` all being rejected.

#### Writing the policy where cargo will read it

```console
$ cargo-witness --write-cargo-config --min-publish-age "7 days"
cargo-witness --write-cargo-config -> .cargo\config.toml
  this file does not exist yet; it will be created.
  created: registry.global-min-publish-age = "7 days"
  exemptions: (none)

  Your cargo is 1.95.0. cargo enforces these keys from Rust 1.100
  (stabilized in rust-lang/cargo#17335; nightly -Zmin-publish-age before
  that), so on this toolchain the file is inert until you upgrade.
  Either way cargo only gates RESOLUTION, and its own rule exempts versions
  already recorded in Cargo.lock. Run
    cargo-witness --scan --min-publish-age "7 days"
  to audit the pinned half.
```

The edit is line-based, preserving all other keys, comments, blank lines, and EOL style. Existing different values are printed before changing. Both `[registry]` table and top-level dotted `registry.global-min-publish-age = "..."` spellings are respected (TOML forbids mixing them). Target another file with `--cargo-config <path>`.

Exemptions are recorded as a `# cargo-witness-exclude = [...]` marker comment next to the key (RFC 3923 defers per-package excludes to future work). If the file already sets `resolver.incompatible-publish-age = "allow"`, a note is printed without rewriting it.

#### Edge cases

| Case | Behaviour |
|------|-----------|
| No `created_at` on the version | `unchecked`, reported, **never blocked**. Mirrors, vendored sources, and alternate registries legitimately publish no time, and RFC 3923 exempts registries without `pubtime`. |
| Age exactly at the threshold | Cleared, not gated. |
| Git and path dependencies | Never reach the gate. They have no registry publish time. |
| The whole crate 404s | Stays `VERSION_REMOVED` / `CRATE_REMOVED`. Not double-reported. |
| Unparseable duration | Exit 2, naming the accepted units. |
| Gated **and** carrying a high/medium flag | One entry saying both, not two findings. SARIF result is raised to `error`. |

#### Exempting a crate

```bash
# One crate, or one exact version:
cargo-witness --scan --min-publish-age "7 days" \
  --min-publish-age-exclude internal-crate \
  --min-publish-age-exclude hotfix@2.1.0
```

Or through the allowlist:

```json
{ "allow": [{ "name": "internal-crate", "flag": "PUBLISH_AGE" }] }
```

The gate deliberately does **not** read `.cargo/config.toml` during a scan, so adopting cargo's key does not silently change existing `--scan` behaviour.

</details>

<a name="github-action"></a>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/divider-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/divider-light.svg">
  <img alt="" src=".github/assets/divider-light.svg" width="100%">
</picture>

## GitHub Action

`action.yml` runs cargo-witness in CI mode and fails the build (exit 1) if a newly-added dependency is suspicious:

```yaml
- uses: Booyaka101/cargo-witness@v1
  id: witness
  with:
    cargo-lock: Cargo.lock
    github-token: ${{ github.token }}
    fail-on: medium            # high | medium | info
    sarif: cargo-witness.sarif # optional, for code scanning
# Later steps can read outputs:
#   ${{ steps.witness.outputs.suspicious-count }}
#   ${{ steps.witness.outputs.suspicious }}   # JSON array
```

Inputs: `cargo-lock`, `base-ref`, `github-token`, `fail-on`, `sarif`, `config`, `min-publish-age`, `min-publish-age-exclude`. `base-ref` defaults to `github.event.pull_request.base.sha` (via `GITHUB_EVENT_PATH`), then `origin/${GITHUB_BASE_REF}`, then `HEAD~1`. It writes a **job summary** table, sets `suspicious-count` / `suspicious` outputs, and pins SARIF 2.1.0 alerts to exact `Cargo.lock` `[[package]]` line ranges with `partialFingerprints`. The bundle (`dist/action.js`, built via `npm run build:action` with `@vercel/ncc`) is **native-free** and uses an in-memory store on ephemeral runners, while the CLI/daemon keep a persistent SQLite store.

See [`docs/example-workflow.yml`](docs/example-workflow.yml) for a ready-to-copy workflow.

<details>
<summary><strong>Runner requirements (node24)</strong></summary>

The action runs on `node24`, so it needs a runner image that ships Node 24. Two cases do not:

- **macOS 13.4 and older, including unpatched `macos-13` runners.** Node 24 requires macOS >= 13.5. `macos-14` and later are fine.
- **ARM32 runners (`linux/arm`, armv7l, 32-bit Raspberry Pi and similar).** Node.js publishes no `linux-armv7l` build for Node 24. ARM64 is unaffected.

If you are on one of those, `cargo-witness@v1.5.0` still declares `node20`, only until 2026-09-23 when GitHub removes the Node 20 runtime from runners.

</details>

<a name="telemetry"></a>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/divider-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/divider-light.svg">
  <img alt="" src=".github/assets/divider-light.svg" width="100%">
</picture>

## Telemetry

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/metrics-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/metrics-light.svg">
    <img alt="cargo-witness severity model telemetry" src=".github/assets/metrics-light.svg" width="100%">
  </picture>
</p>

<a name="reference"></a>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/divider-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/divider-light.svg">
  <img alt="" src=".github/assets/divider-light.svg" width="100%">
</picture>

## Reference

<details>
<summary><strong>CLI options, allowlist, and environment variables</strong></summary>

| Option | Effect |
|--------|--------|
| `--lock <path>` | Path to `Cargo.lock` (default `Cargo.lock`). |
| `--base <ref>` | (`--ci`) Git ref to diff `Cargo.lock` against (default `HEAD~1`). |
| `--concurrency <n>` | Parallel crate checks (default 5). |
| `--db <path>` | SQLite DB path (default `~/.cargo-witness/witness.db`). |
| `--config <path>` | Allowlist file (default `./.cargo-witness.json`). |
| `--fail-on <level>` | Exit non-zero at/above severity `high\|medium\|info` (default `medium`). |
| `--sarif <path>` | Write a SARIF 2.1.0 report for GitHub code scanning. |
| `--no-recheck` | Skip the 24h registry metadata re-check of already-cleared packages. |
| `--min-publish-age <span>` | Flag lockfile pins younger than `<span>` (RFC 3923 grammar). Off unless passed. |
| `--min-publish-age-exclude <name>` | Exempt a crate from the gate; repeatable, `name` or `name@version`. |
| `--cargo-config <path>` | Target for `--write-cargo-config` (default `.cargo/config.toml`). |
| `--json` | Machine-readable output (`--scan` / `--report`). |
| `--now` | (`--daemon`) run one scan immediately on startup. |
| `--quiet`, `-q` | Suppress per-crate progress lines. |
| `--version`, `-V` | Print version. |

Extra modes: `--history` prints recent scan runs; `--report --json` emits the suspicious list as JSON; `--diff <name> <version>` shows how a crate's published artifact differs from its source (unified diff of modified `build.rs` / source); `--write-cargo-config --min-publish-age <span>` writes the threshold into `.cargo/config.toml` for cargo's own resolver gate.

`--scan` and `--ci` exit non-zero when a finding meets `--fail-on`. `--daemon` shuts down cleanly on Ctrl-C / SIGTERM.

#### Allowlist (suppressing accepted findings)

Mute accepted findings with `.cargo-witness.json` (or `--config <path>`):

```json
{
  "allow": [
    { "name": "ring", "flag": "BINARY_NOT_IN_GIT" },
    { "name": "foo", "version": "1.2.3", "flag": "SOURCE_MODIFIED", "file": "src/gen.rs" }
  ]
}
```

Omitted `version` / `flag` / `file` (or `"*"`) match anything. Suppressed findings are counted and reported but do not mark the package SUSPICIOUS.

#### Environment

| Var | Effect |
|-----|--------|
| `GITHUB_TOKEN` | Raises the GitHub git-trees API limit from 60/hr to 5000/hr. Recommended for scanning large lockfiles. |
| `GITLAB_TOKEN` | Raises GitLab API rate limits. |
| `GITEA_TOKEN` | Raises Gitea/Forgejo/Codeberg API rate limits. |
| `CARGO_WITNESS_NO_NOTIFY` | Disables desktop notifications (set this in CI/headless). |

Network calls retry with exponential backoff on 429/5xx and honour `Retry-After` / `x-ratelimit-reset`. Git trees and `build.rs` blobs are cached per repo tag, so workspace siblings (e.g. `serde` + `serde_derive`) reuse a single fetch. State is stored in SQLite at `~/.cargo-witness/witness.db`; already-checked `name@version` pairs are skipped on subsequent runs.

</details>

<details>
<summary><strong>Module map (how it works)</strong></summary>

1. **`src/cargo-lock.js`**: parse `Cargo.lock`, keep only `registry+` packages.
2. **`src/store.js` / `src/db.js`**: storage interface with two backends: persistent SQLite (CLI/daemon) and pure-JS in-memory (Action/tests).
3. **`src/fetcher.js`**: GET crates.io API v1 for repository + checksum + yanked; download `.crate` from `static.crates.io/crates/{name}/{name}-{ver}.crate`; verify sha256; extract; compute each file's git blob SHA.
4. **`src/git-tree.js`**: git-trees API (path → blob SHA), trying tag formats `v{ver}`, `{ver}`, `{name}-{ver}`, `{name}-v{ver}`; raw-blob fetch for content confirmation.
5. **`src/build-inputs.js` / `src/differ.js`**: static `build.rs` / `include_*!` / `Cargo.toml` build-input scanner + workspace-aware blob-SHA diff → `CLEAN` / `SUSPICIOUS` / `NO_GIT_TAG` plus flags.
6. **`src/publish-age.js` / `src/cargo-config.js`**: RFC 3923 duration parsing, the age gate, and the `.cargo/config.toml` reader/writer.
7. **`src/severity.js` / `src/allowlist.js`**: severity model + suppression.
8. **`src/scanner.js` / `src/notifier.js`**: orchestrate, record, desktop-notify.
9. **`src/report.js` / `src/sarif.js`**: severity table / JSON / SARIF output.
10. **`bin/cargo-witness.js`**: CLI; **`src/action.js`**: GitHub Action entry.

</details>

<details>
<summary><strong>Implementation notes (verified against live services)</strong></summary>

- The crates.io **version** endpoint (`/api/v1/crates/{n}/{v}`) returns only `{ version: {...} }`. There is **no** top-level `crate` object; the repository URL is at `version.repository`.
- The API's `dl_path` (`/api/v1/crates/{n}/{v}/download`) is a crates.io redirect path, **not** a `static.crates.io` path. Prefixing it onto `static.crates.io` returns **403**, so cargo-witness downloads from the direct CDN pattern instead.
- `action.yml` uses `using: node24`. GitHub removes Node 20 from runners on **2026-09-23**. `test/action-runtime.test.js` fails if `runs.using` names a runtime that is gone or within 180 days of going.
- `npm run validate:action` runs `@action-validator/cli` without letting its stale wasm enum (last published 2024-02-23, stops at `node20`) veto the runtime. The wrapper re-validates with the runtime swapped for one the schema accepts; any other validator error still fails.
- Content comparison uses the **git blob SHA** returned by the trees API (`sha1("blob "+len+"\0"+content)`), checking every shared file with **no extra network calls**. Only a SHA mismatch triggers a raw fetch, confirmed against newline-normalised content to avoid CRLF false positives.
- Bundling a native module into a GitHub Action would commit a platform-specific binary that breaks on other runner OSes; the action therefore uses the in-memory store and its bundle is native-free.

</details>

<details>
<summary><strong>Tests (10 suites, 207 assertions)</strong></summary>

```bash
npm test        # 10 suites, 207 assertions
```

- `action-runtime.test.js`: `action.yml` declares a runtime GitHub still runs, the scoped `validate:action` gate still fails on any other schema error, and Dockerfile `FROM node:<major>` stages satisfy `package.json` `engines.node`.
- `build-inputs.test.js`: Rust comment/string tokenizer, `cc::Build` / `Command::new` / `include_bytes!` / `include_str!` reachability, rustdoc attribute exclusion, custom `[package].build`, and `build = false` handling.
- `differ.test.js`: blob-SHA diff, non-Rust `BUILD_INPUT_DRIFT` and `ASSET_DRIFT`, benign doc/README silence, workspace false-positive fix, real-attack detection, truncated-tree handling, content-suspect detection.
- `publish-age.test.js`: RFC 3923 duration grammar against cargo's own accept/reject vectors, threshold evaluation, `.cargo/config.toml` round trip, offline end-to-end run covering fresh pins, boundary pins, missing publish time, git/path deps, unresolvable git side, combined high-flag case, exemptions, `--json`, SARIF levels, and every CLI exit code.
- `manifest.test.js`: dependency-name extraction (all tables, renames, workspace inheritance), injected-dependency case, and conservative suppressions.
- `cargo-lock.test.js`: lockfile parser (registry vs git/local, CRLF, alt registries).
- `ci-diff.test.js`: multi-commit `--base` lockfile set diffing, parallel versions, newly introduced lockfiles, subdirectory lockfiles, and Action `resolveBaseRef` precedence.
- `units.test.js`: severity model, allowlist suppression, SARIF shape with exact `Cargo.lock` lines and `partialFingerprints`, `config.userAgent` sync, OIDC normalization/history evaluation, and diff algorithm.
- `hosts.test.js`: GitHub / GitLab (paginated) / Gitea-Codeberg providers, rate-limit handling.
- `integration.test.js`: fully offline end-to-end with a local mock server serving crates.io / static CDN / GitHub / GitLab (real blob SHAs) and `.crate` tarballs built on the fly, asserting every detection (including GitLab OIDC, `TRUSTPUB_DOWNGRADE`, `TRUSTPUB_REPO_CHANGED`, cached/non-fatal history lookup, and multi-commit `--ci --base` SARIF output), exact-commit + `path_in_vcs` resolution, workspace resolution, and allowlist suppression.

</details>

Docs: [`docs/FAQ.md`](docs/FAQ.md) &middot; [`docs/example-workflow.yml`](docs/example-workflow.yml) &middot; [`CHANGELOG.md`](CHANGELOG.md) &middot; [`CONTRIBUTING.md`](CONTRIBUTING.md) &middot; [`SECURITY.md`](SECURITY.md)

License: [MIT](LICENSE)
