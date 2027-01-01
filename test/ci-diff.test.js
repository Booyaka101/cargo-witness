'use strict';
const assert = require('assert');
const cp = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { diffAddedPackages, resolveBaseRef } = require('../src/ci');

const SRC = 'registry+https://github.com/rust-lang/crates.io-index';

let passed = 0;
function test(name, fn) {
  try { fn(); passed++; console.log(`  ok  ${name}`); }
  catch (e) { console.error(`  FAIL ${name}: ${e.message}`); process.exitCode = 1; }
}

function lockEntry(name, version, source = SRC) {
  return `[[package]]\nname = "${name}"\nversion = "${version}"\nsource = "${source}"\nchecksum = "abc"\n`;
}

function makeRepo() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cw-cidiff-'));
  const git = (...args) => cp.execFileSync('git', args, { cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  git('init', '-q');
  git('config', 'user.email', 't@t');
  git('config', 'user.name', 't');
  const write = (rel, body) => {
    const abs = path.join(dir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, body);
  };
  const commit = (msg) => {
    git('add', '-A');
    git('commit', '-qm', msg);
    return git('rev-parse', 'HEAD');
  };
  const inDir = (fn) => {
    const prev = process.cwd();
    process.chdir(dir);
    try { return fn(); } finally { process.chdir(prev); }
  };
  return { dir, write, commit, inDir, cleanup: () => fs.rmSync(dir, { recursive: true, force: true }) };
}

test('multi-commit PR baseRef catches deps added before HEAD~1 and handles parallel versions', () => {
  const repo = makeRepo();
  try {
    repo.write('Cargo.lock', [lockEntry('alpha', '1.0.0'), lockEntry('syn', '1.0.109')].join('\n'));
    const baseSha = repo.commit('base');

    // Commit 1 of PR: adds beta and parallel syn@2.0.50 (leaves syn@1.0.109 intact).
    repo.write('Cargo.lock', [
      lockEntry('alpha', '1.0.0'),
      lockEntry('beta', '2.0.0'),
      lockEntry('syn', '1.0.109'),
      lockEntry('syn', '2.0.50'),
    ].join('\n'));
    repo.commit('pr commit 1');

    // Commit 2 of PR: unrelated file edit so HEAD~1 no longer contains Cargo.lock changes.
    repo.write('README.md', 'docs update\n');
    repo.commit('pr commit 2');

    // Default HEAD~1 misses commit 1; explicit baseRef catches both added packages.
    assert.deepStrictEqual(repo.inDir(() => diffAddedPackages('Cargo.lock')), []);
    assert.deepStrictEqual(
      repo.inDir(() => diffAddedPackages('Cargo.lock', { baseRef: baseSha })),
      [
        { name: 'beta', version: '2.0.0' },
        { name: 'syn', version: '2.0.50' },
      ]
    );
  } finally {
    repo.cleanup();
  }
});

test('newly introduced lockfile absent at baseRef returns all registry packages', () => {
  const repo = makeRepo();
  try {
    repo.write('README.md', 'hello\n');
    const baseSha = repo.commit('base without lockfile');

    repo.write('Cargo.lock', [
      lockEntry('evil-crate', '6.6.6'),
      '[[package]]\nname = "local-app"\nversion = "0.1.0"\n',
      lockEntry('git-dep', '1.0.0', 'git+https://github.com/acme/repo#deadbeef'),
    ].join('\n'));
    repo.commit('add lockfile');

    assert.deepStrictEqual(
      repo.inDir(() => diffAddedPackages('Cargo.lock', { baseRef: baseSha })),
      [{ name: 'evil-crate', version: '6.6.6' }]
    );
  } finally {
    repo.cleanup();
  }
});

test('subdirectory lockfile resolves cleanly relative to repo root', () => {
  const repo = makeRepo();
  try {
    repo.write('crates/app/Cargo.lock', lockEntry('alpha', '1.0.0'));
    const baseSha = repo.commit('base');
    repo.write('crates/app/Cargo.lock', [lockEntry('alpha', '1.0.0'), lockEntry('added', '0.2.0')].join('\n'));
    repo.commit('add dep in subdir');

    const prev = process.cwd();
    process.chdir(path.join(repo.dir, 'crates', 'app'));
    try {
      assert.deepStrictEqual(diffAddedPackages('Cargo.lock', { baseRef: baseSha }), [{ name: 'added', version: '0.2.0' }]);
    } finally {
      process.chdir(prev);
    }
  } finally {
    repo.cleanup();
  }
});

test('unchanged lockfile returns empty array', () => {
  const repo = makeRepo();
  try {
    repo.write('Cargo.lock', lockEntry('alpha', '1.0.0'));
    const baseSha = repo.commit('base');
    repo.write('README.md', 'change\n');
    repo.commit('unrelated');
    assert.deepStrictEqual(repo.inDir(() => diffAddedPackages('Cargo.lock', { baseRef: baseSha })), []);
  } finally {
    repo.cleanup();
  }
});

test('bad baseRef returns empty array gracefully', () => {
  const repo = makeRepo();
  try {
    repo.write('Cargo.lock', lockEntry('alpha', '1.0.0'));
    repo.commit('only commit');
    assert.deepStrictEqual(repo.inDir(() => diffAddedPackages('Cargo.lock', { baseRef: 'nonexistent-ref' })), []);
  } finally {
    repo.cleanup();
  }
});

test('resolveBaseRef honors explicit > event PR base sha > origin/GITHUB_BASE_REF > HEAD~1', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cw-ev-'));
  const evPath = path.join(dir, 'event.json');
  fs.writeFileSync(evPath, JSON.stringify({ pull_request: { base: { sha: 'deadbeef1234' } } }));
  const badEv = path.join(dir, 'bad.json');
  fs.writeFileSync(badEv, '{not json');
  try {
    assert.strictEqual(resolveBaseRef({ explicit: 'origin/custom', env: { GITHUB_EVENT_PATH: evPath, GITHUB_BASE_REF: 'main' } }), 'origin/custom');
    assert.strictEqual(resolveBaseRef({ env: { GITHUB_EVENT_PATH: evPath, GITHUB_BASE_REF: 'main' } }), 'deadbeef1234');
    assert.strictEqual(resolveBaseRef({ env: { GITHUB_EVENT_PATH: badEv, GITHUB_BASE_REF: 'main' } }), 'origin/main');
    assert.strictEqual(resolveBaseRef({ env: {} }), 'HEAD~1');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

console.log(`\n${passed} assertions passed.`);
console.log(process.exitCode ? 'SOME TESTS FAILED' : 'ALL TESTS PASSED');
