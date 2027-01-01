'use strict';
const fs = require('fs');
const path = require('path');
const cp = require('child_process');
const { runScan } = require('./scanner');
const { parseCargoLock, parseCargoLockText, isCratesIoSource } = require('./cargo-lock');
const { loadAllowlist } = require('./allowlist');
const { toSarif } = require('./sarif');
const { maxSeverity, atLeast } = require('./severity');

/**
 * STEP 8 (--ci) - CI mode.
 *
 * Compares the registry package sets of `git show {baseRef}:{lockPath}` and the
 * current `lockPath` (default baseRef: `HEAD~1`), scans only newly added
 * packages, prints a JSON report to stdout, and exits 1 if any are SUSPICIOUS.
 *
 * @returns {Promise<{exitCode:number, report:object}>}
 */
async function runCi(lockPath = 'Cargo.lock', {
  concurrency = 5, store, sarif, configPath, failOn = 'medium', recheck = true,
  publishAge = null, baseRef = 'HEAD~1',
} = {}) {
  const effectiveBase = baseRef || 'HEAD~1';
  // The lockfile diff yields only name+version, so carry each package's
  // `source` over from the lockfile itself: without it an added alternate-
  // registry crate would be probed against crates.io, where a 404 means
  // nothing.
  const added = withLockfileSource(diffAddedPackages(lockPath, { baseRef: effectiveBase }), lockPath);

  // The store is injected by the caller: the CLI passes a persistent SQLite
  // store; the GitHub Action passes a pure-JS in-memory store so its bundle
  // carries no platform-specific native binary. Default to memory.
  const db = store || require('./store').createMemoryStore();
  const allow = loadAllowlist(configPath);

  // Added packages already recorded in the store keep their stored verdict —
  // a re-run must not silently pass a package we already flagged.
  const known = [];
  for (const p of added) {
    const s = db.getStoredStatus(p.name, p.version);
    if (s) known.push({ name: p.name, version: p.version, ...s });
  }

  // Pass ALL added packages: runScan skips already-recorded ones in its scan
  // pass but may refresh their registry state in the re-check pass (persistent
  // store only; the Action's fresh in-memory store has nothing due).
  const { results, rechecked, suppressedCount, publishAge: publishAgeSummary } = await runScan({
    lockPath,
    packages: added,
    db,
    concurrency,
    allowRules: allow.rules,
    log: (m) => process.stderr.write(m + '\n'),
    recheck,
    publishAge,
  });

  // A re-check may have updated a known package's verdict (e.g. its version
  // was deleted from crates.io since we cleared it) — prefer the fresh state.
  const refreshed = new Map((rechecked || []).map((r) => [`${r.name}@${r.version}`, r]));
  const scanned = [
    ...known.map((k) => {
      const r = refreshed.get(`${k.name}@${k.version}`);
      return r
        ? { name: k.name, version: k.version, status: r.status, flags: r.flags || [] }
        : { name: k.name, version: k.version, status: k.status, flags: k.flags };
    }),
    ...results.map((r) => ({ name: r.name, version: r.version, status: r.status, flags: r.flags || [] })),
  ];

  const suspicious = scanned
    .filter((s) => s.status === 'SUSPICIOUS')
    .map((s) => ({ name: s.name, version: s.version, flags: s.flags }));

  // Worst severity across findings, gated by fail-on.
  const worst = suspicious
    .map((p) => maxSeverity(p.flags))
    .reduce((a, b) => (atLeast(b, a || 'info') ? b : a), null);
  const gated = worst && atLeast(worst, failOn);

  const report = {
    lockPath,
    baseRef: effectiveBase,
    addedPackages: added,
    scanned,
    suspicious,
    suspiciousCount: suspicious.length,
    suppressedCount: suppressedCount || 0,
    worstSeverity: worst,
    failOn,
    ...(publishAgeSummary ? { publishAge: publishAgeSummary } : {}),
  };

  if (sarif) {
    fs.writeFileSync(sarif, JSON.stringify(toSarif(suspicious, lockPath), null, 2));
  }

  process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  return { exitCode: gated ? 1 : 0, report };
}

/**
 * Tag each diffed package with whether the lockfile sources it from crates.io.
 * A package no longer present in the lockfile keeps `cratesIo` unset (unknown).
 */
function withLockfileSource(added, lockPath) {
  let sources;
  try {
    sources = new Map(
      parseCargoLock(lockPath, { withSource: true }).map((p) => [`${p.name}@${p.version}`, p.source])
    );
  } catch {
    return added; // unreadable lockfile: the scan itself will report it
  }
  return added.map((p) => {
    const source = sources.get(`${p.name}@${p.version}`);
    return source === undefined ? p : { ...p, source, cratesIo: isCratesIoSource(source) };
  });
}

/**
 * Resolve the base git ref for Action CI diffs: explicit input, then
 * `github.event.pull_request.base.sha` from `GITHUB_EVENT_PATH`, then
 * `origin/${GITHUB_BASE_REF}`, falling back to `HEAD~1`.
 */
function resolveBaseRef({ explicit, env = process.env } = {}) {
  if (explicit) return explicit;
  if (env.GITHUB_EVENT_PATH) {
    try {
      const ev = JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, 'utf8'));
      const sha = ev && ev.pull_request && ev.pull_request.base && ev.pull_request.base.sha;
      if (typeof sha === 'string' && sha.trim()) return sha.trim();
    } catch {
      /* ignore missing/unreadable event payload and fall through */
    }
  }
  if (env.GITHUB_BASE_REF && env.GITHUB_BASE_REF.trim()) {
    return `origin/${env.GITHUB_BASE_REF.trim()}`;
  }
  return 'HEAD~1';
}

function repoRelativeLockPath(lockPath) {
  try {
    const top = cp.execFileSync('git', ['rev-parse', '--show-toplevel'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
    if (top) return path.relative(top, path.resolve(lockPath)).split(path.sep).join('/');
  } catch {
    /* fallback below */
  }
  return String(lockPath).replace(/\\/g, '/').replace(/^\.\//, '');
}

/**
 * Compare parsed Cargo.lock package sets at `baseRef` vs current `lockPath`.
 * Eliminates diff-hunk context parsing bugs and handles parallel versions cleanly.
 *
 * @param {string} lockPath
 * @param {{baseRef?:string}} [opts]
 * @returns {Array<{name:string, version:string}>}
 */
function diffAddedPackages(lockPath, { baseRef = 'HEAD~1' } = {}) {
  const ref = baseRef || 'HEAD~1';
  let currentPkgs;
  try {
    currentPkgs = parseCargoLock(lockPath);
  } catch {
    return [];
  }

  const gitLockPath = repoRelativeLockPath(lockPath);
  let baseText = '';
  try {
    baseText = cp.execFileSync('git', ['show', `${ref}:${gitLockPath}`], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (e) {
    // Distinguish a newly introduced lockfile (ref exists, file absent at ref)
    // from an invalid ref / non-repo / shallow checkout.
    try {
      cp.execFileSync('git', ['rev-parse', '--verify', `${ref}^{commit}`], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      baseText = '';
    } catch {
      process.stderr.write(
        `cargo-witness --ci: could not resolve git base ref ${ref} (${e.message.split('\n')[0]}). Treating as no changes.\n`
      );
      return [];
    }
  }

  const baseSet = new Set(parseCargoLockText(baseText).map((p) => `${p.name}@${p.version}`));
  const seen = new Set();
  const added = [];
  for (const p of currentPkgs) {
    const key = `${p.name}@${p.version}`;
    if (baseSet.has(key) || seen.has(key)) continue;
    seen.add(key);
    added.push({ name: p.name, version: p.version });
  }
  return added;
}

module.exports = { runCi, diffAddedPackages, resolveBaseRef };
