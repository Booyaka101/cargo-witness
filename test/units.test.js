'use strict';
const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { config } = require('../src/config');
const pkg = require('../package.json');
const { normalizeTrustpub, attestedAnchor, evaluateTrustpubHistory } = require('../src/fetcher');
const { severityOf, maxSeverity, isSuspicious, atLeast } = require('../src/severity');
const { applyAllowlist, loadAllowlist } = require('../src/allowlist');
const { toSarif, fingerprint } = require('../src/sarif');
const { diffOps } = require('../src/inspect');

let passed = 0;
function test(name, fn) {
  try { fn(); passed++; console.log(`  ok  ${name}`); }
  catch (e) { console.error(`  FAIL ${name}: ${e.message}`); process.exitCode = 1; }
}

// --- severity ---------------------------------------------------------------
test('severity mapping + maxSeverity', () => {
  assert.strictEqual(severityOf('BUILD_RS_INJECTED'), 'high');
  assert.strictEqual(severityOf('TRUSTPUB_DOWNGRADE'), 'high');
  assert.strictEqual(severityOf('TRUSTPUB_REPO_CHANGED'), 'high');
  assert.strictEqual(severityOf('BUILD_INPUT_DRIFT'), 'high');
  assert.strictEqual(severityOf('MANIFEST_DRIFT'), 'high');
  assert.strictEqual(severityOf('MANIFEST_FEATURE_DRIFT'), 'medium');
  assert.strictEqual(severityOf('ASSET_DRIFT'), 'info');
  assert.strictEqual(severityOf({ flag: 'SOURCE_MODIFIED' }), 'medium');
  assert.strictEqual(severityOf('YANKED'), 'info');
  assert.strictEqual(maxSeverity([{ flag: 'YANKED' }, { flag: 'SOURCE_MODIFIED' }]), 'medium');
  assert.strictEqual(maxSeverity([{ flag: 'YANKED' }, { flag: 'BUILD_RS_INJECTED' }]), 'high');
  assert.strictEqual(maxSeverity([{ flag: 'ASSET_DRIFT' }]), 'info');
  assert.strictEqual(maxSeverity([]), null);
});

test('isSuspicious: medium+ yes, info-only no', () => {
  assert.strictEqual(isSuspicious([{ flag: 'YANKED' }]), false);
  assert.strictEqual(isSuspicious([{ flag: 'FILE_NOT_IN_GIT' }]), true);
  assert.strictEqual(isSuspicious([{ flag: 'CHECKSUM_MISMATCH' }]), true);
});

test('atLeast threshold gating', () => {
  assert.strictEqual(atLeast('high', 'medium'), true);
  assert.strictEqual(atLeast('medium', 'high'), false);
  assert.strictEqual(atLeast('info', 'medium'), false);
  assert.strictEqual(atLeast(null, 'info'), false);
});

// --- allowlist --------------------------------------------------------------
test('applyAllowlist suppresses matching, keeps others', () => {
  const rules = [
    { name: 'ring', flag: 'BINARY_NOT_IN_GIT' },
    { name: 'foo', version: '1.2.3', flag: 'SOURCE_MODIFIED', file: 'src/gen.rs' },
  ];
  const r1 = applyAllowlist(rules, 'ring', '0.17.0', [
    { flag: 'BINARY_NOT_IN_GIT', file: 'a.so' }, { flag: 'BUILD_RS_INJECTED', file: 'build.rs' },
  ]);
  assert.strictEqual(r1.suppressed.length, 1);
  assert.strictEqual(r1.kept.length, 1);
  assert.strictEqual(r1.kept[0].flag, 'BUILD_RS_INJECTED');

  // version mismatch → not suppressed
  const r2 = applyAllowlist(rules, 'foo', '9.9.9', [{ flag: 'SOURCE_MODIFIED', file: 'src/gen.rs' }]);
  assert.strictEqual(r2.suppressed.length, 0);

  // exact version+file match → suppressed
  const r3 = applyAllowlist(rules, 'foo', '1.2.3', [{ flag: 'SOURCE_MODIFIED', file: 'src/gen.rs' }]);
  assert.strictEqual(r3.suppressed.length, 1);
});

test('loadAllowlist reads file, tolerates missing', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cw-allow-'));
  const p = path.join(dir, '.cargo-witness.json');
  fs.writeFileSync(p, JSON.stringify({ allow: [{ name: 'x', flag: 'YANKED' }] }));
  assert.strictEqual(loadAllowlist(p).rules.length, 1);
  assert.deepStrictEqual(loadAllowlist(path.join(dir, 'nope.json')).rules, []);
});

// --- sarif ------------------------------------------------------------------
test('toSarif produces valid-shaped 2.1.0 log', () => {
  const sarif = toSarif(
    [{ name: 'evil', version: '6.6.6', flags: [{ flag: 'BUILD_RS_INJECTED', file: 'build.rs' }] }],
    'Cargo.lock'
  );
  assert.strictEqual(sarif.version, '2.1.0');
  assert.ok(sarif.$schema.includes('sarif-2.1.0'));
  const run = sarif.runs[0];
  assert.strictEqual(run.tool.driver.name, 'cargo-witness');
  assert.strictEqual(run.results.length, 1);
  assert.strictEqual(run.results[0].ruleId, 'BUILD_RS_INJECTED');
  assert.strictEqual(run.results[0].level, 'error');
  assert.deepStrictEqual(run.results[0].locations[0].physicalLocation.region, { startLine: 1 });
  const expectedFp = crypto.createHash('sha256').update('BUILD_RS_INJECTED:evil@6.6.6:build.rs').digest('hex');
  assert.strictEqual(run.results[0].partialFingerprints.primaryLocationLineHash, expectedFp);
  assert.ok(run.tool.driver.rules.some((r) => r.id === 'BUILD_RS_INJECTED'));
});

test('toSarif maps exact Cargo.lock lines across parallel versions', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cw-sarif-loc-'));
  const lockPath = path.join(dir, 'Cargo.lock');
  fs.writeFileSync(lockPath, [
    'version = 3',
    '',
    '[[package]]',
    'name = "foo"',
    'version = "1.0.0"',
    'source = "registry+https://github.com/rust-lang/crates.io-index"',
    'checksum = "aaa"',
    '',
    '[[package]]',
    'name = "foo"',
    'version = "2.0.0"',
    'source = "registry+https://github.com/rust-lang/crates.io-index"',
    'checksum = "bbb"',
    '',
  ].join('\n'));
  try {
    const sarif = toSarif([
      { name: 'foo', version: '2.0.0', flags: [{ flag: 'TRUSTPUB_DOWNGRADE', file: null }] },
      { name: 'missing', version: '0.1.0', flags: [{ flag: 'TRUSTPUB_REPO_CHANGED', file: null }] },
    ], lockPath);
    const [r1, r2] = sarif.runs[0].results;
    assert.deepStrictEqual(r1.locations[0].physicalLocation.region, { startLine: 9, endLine: 13 });
    assert.strictEqual(r1.level, 'error');
    assert.strictEqual(r1.partialFingerprints.primaryLocationLineHash, fingerprint('TRUSTPUB_DOWNGRADE', 'foo', '2.0.0', null));
    assert.deepStrictEqual(r2.locations[0].physicalLocation.region, { startLine: 1 });
    assert.strictEqual(r2.level, 'error');
    assert.ok(sarif.runs[0].tool.driver.rules.some((r) => r.id === 'TRUSTPUB_DOWNGRADE'));
    assert.ok(sarif.runs[0].tool.driver.rules.some((r) => r.id === 'TRUSTPUB_REPO_CHANGED'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// --- config + trustpub ------------------------------------------------------
test('config.userAgent stays synced with package.json version', () => {
  assert.ok(config.userAgent.startsWith(`cargo-witness/${pkg.version} `), config.userAgent);
});

test('normalizeTrustpub and attestedAnchor handle GitHub, GitLab, and category alias', () => {
  const gh = normalizeTrustpub({ provider: 'GitHub', repository: 'Acme/Crate', run_id: '12', sha: 'abc123' });
  assert.strictEqual(gh.provider, 'github');
  assert.strictEqual(gh.repository, 'Acme/Crate');
  assert.strictEqual(gh.repoKey, 'github:acme/crate');
  assert.strictEqual(gh.url, 'https://github.com/Acme/Crate');
  assert.strictEqual(gh.runId, '12');

  const gl = normalizeTrustpub({ category: 'gitlab', project_path: '/group/sub/crate/', job_id: 99, sha: 'def456' });
  assert.strictEqual(gl.provider, 'gitlab');
  assert.strictEqual(gl.repository, 'group/sub/crate');
  assert.strictEqual(gl.repoKey, 'gitlab:group/sub/crate');
  assert.strictEqual(gl.url, 'https://gitlab.com/group/sub/crate');
  assert.strictEqual(gl.runId, '99');

  assert.deepStrictEqual(attestedAnchor({ provider: 'gitlab', project_path: 'acme/gl', sha: 's1' }).attestedRepo, 'https://gitlab.com/acme/gl');
  assert.strictEqual(normalizeTrustpub({ provider: 'github' }), null);
  assert.strictEqual(normalizeTrustpub(null), null);
});

test('evaluateTrustpubHistory detects downgrade and repo change while avoiding false positives', () => {
  const gh = { provider: 'github', repository: 'acme/foo' };
  const gl = { category: 'gitlab', project_path: 'acme/foo' };

  // Downgrade from GitHub OIDC to manual token
  const down = evaluateTrustpubHistory(
    [
      { num: '1.1.0', yanked: false, created_at: '2026-02-01T00:00:00Z', trustpub_data: null },
      { num: '1.0.0', yanked: false, created_at: '2026-01-01T00:00:00Z', trustpub_data: gh },
    ],
    '1.1.0',
    null,
    '2026-02-01T00:00:00Z'
  );
  assert.strictEqual(down.length, 1);
  assert.strictEqual(down[0].flag, 'TRUSTPUB_DOWNGRADE');

  // Repo/provider change GitHub -> GitLab
  const changed = evaluateTrustpubHistory(
    [
      { num: '1.0.0', yanked: false, created_at: '2026-01-01T00:00:00Z', trustpub_data: gh },
    ],
    '1.1.0',
    gl,
    '2026-02-01T00:00:00Z'
  );
  assert.strictEqual(changed.length, 1);
  assert.strictEqual(changed[0].flag, 'TRUSTPUB_REPO_CHANGED');

  // Same repo with different casing -> clean
  assert.deepStrictEqual(
    evaluateTrustpubHistory(
      [{ num: '1.0.0', yanked: false, created_at: '2026-01-01T00:00:00Z', trustpub_data: gh }],
      '1.1.0',
      { provider: 'GITHUB', repository: 'ACME/FOO' },
      '2026-02-01T00:00:00Z'
    ),
    []
  );

  // Yanked prior OIDC version and future OIDC version are ignored
  assert.deepStrictEqual(
    evaluateTrustpubHistory(
      [
        { num: '1.0.0', yanked: true, created_at: '2026-01-01T00:00:00Z', trustpub_data: gh },
        { num: '2.0.0', yanked: false, created_at: '2026-03-01T00:00:00Z', trustpub_data: gh },
      ],
      '1.1.0',
      null,
      '2026-02-01T00:00:00Z'
    ),
    []
  );

  // Normal non-OIDC crate -> clean
  assert.deepStrictEqual(
    evaluateTrustpubHistory(
      [{ num: '1.0.0', yanked: false, created_at: '2026-01-01T00:00:00Z', trustpub_data: null }],
      '1.1.0',
      null,
      '2026-02-01T00:00:00Z'
    ),
    []
  );

  // Missing created_at falls back to semver ordering
  const semverDown = evaluateTrustpubHistory(
    [{ num: '1.0.0', yanked: false, trustpub_data: gl }],
    '1.0.1',
    null,
    null
  );
  assert.strictEqual(semverDown[0].flag, 'TRUSTPUB_DOWNGRADE');
});

// --- diff algorithm --------------------------------------------------------
test('diffOps: detects added/removed lines (build.rs injection shape)', () => {
  const git = 'fn main() {}\n';
  const pub_ = 'fn main() {\n    steal_env();\n}\n';
  const ops = diffOps(git, pub_);
  const added = ops.filter((o) => o[0] === '+').map((o) => o[1]);
  const removed = ops.filter((o) => o[0] === '-').map((o) => o[1]);
  assert.ok(added.some((l) => l.includes('steal_env')), JSON.stringify(ops));
  assert.ok(removed.some((l) => l.includes('fn main() {}')));
});

test('diffOps: identical input → no +/- ops', () => {
  const ops = diffOps('a\nb\nc', 'a\nb\nc');
  assert.ok(ops.every((o) => o[0] === ' '));
});

console.log(`\n${passed} assertions passed.`);
console.log(process.exitCode ? 'SOME TESTS FAILED' : 'ALL TESTS PASSED');
