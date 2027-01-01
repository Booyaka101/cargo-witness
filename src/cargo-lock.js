'use strict';
const fs = require('fs');

/**
 * STEP 1 — Cargo.lock parser.
 *
 * Cargo.lock is TOML. We walk it line-by-line collecting the fields of each
 * [[package]] block. A package is only returned when its `source` field
 * contains 'registry+' — that means it came from a registry (crates.io etc.),
 * which is the only case we can diff against a published artifact. Packages
 * with a `git+...` source or with no source at all (the local workspace crate)
 * are skipped.
 *
 * @param {string} lockPath path to Cargo.lock
 * @param {{withSource?:boolean, withLocations?:boolean, includeAll?:boolean}} [opts]
 *        `withSource` includes each package's `source` string (used by the
 *        scanner to keep crates.io absence probing off alternate registries).
 *        `withLocations` adds 1-based `{ startLine, endLine }` of the
 *        `[[package]]` block. `includeAll` keeps non-registry packages too.
 *        All default false so the return shape stays stable.
 * @returns {Array<{name:string, version:string, source?:string, startLine?:number, endLine?:number}>}
 */
function parseCargoLock(lockPath, opts = {}) {
  let text;
  try {
    text = fs.readFileSync(lockPath, 'utf8');
  } catch (e) {
    if (e.code === 'ENOENT') {
      throw new Error(
        `Cargo.lock not found at ${lockPath}. Run from a Rust project directory, ` +
        'or point at one with --lock <path>.'
      );
    }
    throw e;
  }
  return parseCargoLockText(text, opts);
}

/**
 * Parse Cargo.lock TOML text into package records.
 *
 * @param {string} text raw Cargo.lock contents
 * @param {{withSource?:boolean, withLocations?:boolean, includeAll?:boolean}} [opts]
 * @returns {Array<{name:string, version:string, source?:string, startLine?:number, endLine?:number}>}
 */
function parseCargoLockText(text, opts = {}) {
  const lines = String(text).split(/\r?\n/);

  const packages = [];
  let cur = null; // {name, version, source, startLine, endLine}

  const flush = () => {
    const isRegistry = cur && cur.source && cur.source.includes('registry+');
    if (cur && cur.name && cur.version && (opts.includeAll || isRegistry)) {
      const p = { name: cur.name, version: cur.version };
      if (opts.withSource && cur.source) p.source = cur.source;
      if (opts.withLocations) {
        p.startLine = cur.startLine;
        p.endLine = cur.endLine;
      }
      packages.push(p);
    }
    cur = null;
  };

  for (let i = 0; i < lines.length; i++) {
    const lineno = i + 1;
    const line = lines[i].trim();
    if (line === '[[package]]') {
      flush();
      cur = { name: null, version: null, source: null, startLine: lineno, endLine: lineno };
      continue;
    }
    // A new top-level table other than [[package]] ends the current package.
    if (line.startsWith('[') && line !== '[[package]]') {
      flush();
      continue;
    }
    if (!cur) continue;
    if (line !== '' && !line.startsWith('#')) cur.endLine = lineno;

    if (line.startsWith('name = ')) {
      cur.name = parseTomlString(line.slice('name = '.length));
    } else if (line.startsWith('version = ')) {
      cur.version = parseTomlString(line.slice('version = '.length));
    } else if (line.startsWith('source = ')) {
      cur.source = parseTomlString(line.slice('source = '.length));
    }
  }
  flush();

  return packages;
}

/** Strip surrounding double-quotes from a TOML string value. */
function parseTomlString(v) {
  const s = v.trim();
  if (s.startsWith('"') && s.endsWith('"')) {
    return s.slice(1, -1);
  }
  return s;
}

/**
 * True when a Cargo.lock `source` string points at crates.io (git or sparse
 * index). Absence probing only makes sense there: a crates.io 404 for a crate
 * that lives on an alternate registry proves nothing.
 */
function isCratesIoSource(source) {
  return /github\.com\/rust-lang\/crates\.io-index|index\.crates\.io/.test(String(source));
}

module.exports = { parseCargoLock, parseCargoLockText, isCratesIoSource };
