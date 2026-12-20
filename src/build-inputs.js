'use strict';
const fs = require('fs');
const path = require('path');
const { parse } = require('smol-toml');

/**
 * Static scanner for non-Rust build inputs referenced from `build.rs` (or a
 * custom `[package].build` script), `Cargo.toml` build fields, and `include_*!`
 * macros across Rust source files.
 *
 * Pure analysis lives in `tokenizeRust`, `parseBuildConfig`, and
 * `analyzeBuildInputs`. `scanCrateBuildInputs` and `confirmContentSuspects`
 * provide the thin filesystem/confirmation wrappers shared by `scanner.js` and
 * `inspect.js`.
 */

const AUTO_GENERATED = new Set([
  'Cargo.toml',
  '.cargo_vcs_info.json',
  '.cargo-ok',
  'Cargo.toml.orig',
  'Cargo.lock',
]);

const BINARY_EXTS = ['.so', '.dll', '.exe', '.dylib', '.wasm', '.a', '.lib', '.o'];

/**
 * Normalise source text for content comparison so benign line-ending /
 * trailing-newline differences never produce false MODIFIED alerts.
 */
function normalizeSource(text) {
  return String(text).replace(/\r\n/g, '\n').replace(/\s+$/g, '');
}

const BUILD_INPUT_EXTS = new Set([
  '.c', '.cc', '.cpp', '.cxx',
  '.h', '.hh', '.hpp', '.hxx',
  '.s', '.asm',
  '.sh', '.bash', '.ps1', '.bat', '.cmd',
  '.py', '.pl', '.rb',
  '.m', '.mm',
  '.cmake', '.mk', '.in', '.def', '.ld', '.lds', '.inc',
]);

const BUILD_INPUT_BASENAMES = new Set([
  'makefile', 'gnumakefile', 'cmakelists.txt',
  'configure', 'configure.ac', 'meson.build', 'ninja.build',
]);

const DOC_EXTS = new Set(['.md', '.markdown', '.rst', '.adoc', '.asciidoc']);

const DOC_BASENAME_PREFIXES = [
  'readme', 'license', 'licence', 'copying', 'notice', 'changelog',
  'changes', 'history', 'authors', 'contributing', 'code_of_conduct',
  'security', 'news', 'thanks', 'patents',
];

const BINARY_EXT_SET = new Set([
  ...BINARY_EXTS,
  '.bin', '.dat', '.gz', '.xz', '.zst', '.bz2', '.zip', '.tar',
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.pdf', '.ttf', '.otf', '.woff', '.woff2',
]);

const BUILD_DIR_TRIGGERS = /\b(?:cc|gcc)\s*::\s*Build\b|\bcmake\s*::\s*Config\b|\bCommand\s*::\s*new\b|\bread_dir\b|\bWalkDir\b|\bglob\b|\bbindgen\b/;

function extOf(rel) {
  const base = path.posix.basename(String(rel)).toLowerCase();
  const dot = base.lastIndexOf('.');
  return dot > 0 ? base.slice(dot) : '';
}

function isDocFile(rel) {
  const norm = String(rel).replace(/\\/g, '/').toLowerCase();
  if (norm.startsWith('docs/') || norm.startsWith('doc/')) return true;
  if (DOC_EXTS.has(extOf(norm))) return true;
  const base = path.posix.basename(norm);
  return DOC_BASENAME_PREFIXES.some(
    (p) => base === p || base.startsWith(`${p}.`) || base.startsWith(`${p}-`) || base.startsWith(`${p}_`)
  );
}

function isBuildInputExt(rel) {
  const base = path.posix.basename(String(rel)).toLowerCase();
  return BUILD_INPUT_BASENAMES.has(base) || BUILD_INPUT_EXTS.has(extOf(base));
}

function isBinaryBuffer(buf, rel = '') {
  if (BINARY_EXT_SET.has(extOf(rel))) return true;
  const limit = Math.min(buf.length, 8192);
  for (let i = 0; i < limit; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

/**
 * Normalise a crate-relative path to POSIX form without leading `./`.
 * Returns null for empty, absolute, or crate-escaping (`..`) paths.
 */
function normalizeRelPath(rawPath, baseDir = '') {
  if (typeof rawPath !== 'string') return null;
  let s = rawPath.trim().replace(/\\/g, '/');
  if (!s) return null;
  // Strip leading slash only when resolving against crate root after concat!
  if (s.startsWith('/') || /^[a-zA-Z]:/.test(s)) return null;
  const joined = baseDir ? `${baseDir}/${s}` : s;
  const norm = path.posix.normalize(joined).replace(/^\.\//, '').replace(/\/+$/, '');
  if (!norm || norm === '.' || norm === '..' || norm.startsWith('../')) return null;
  return norm;
}

function isIdentChar(ch) {
  return !!ch && /[A-Za-z0-9_]/.test(ch);
}

/**
 * Single-pass Rust comment stripper and string-literal extractor.
 * Preserves character offsets in `cleaned` (comments replaced with spaces) so
 * regex/substring scans never match inside comments or split raw strings.
 *
 * @param {string} src
 * @returns {{cleaned:string, strings:Array<{value:string, start:number, end:number}>}}
 */
function tokenizeRust(src) {
  const text = String(src || '');
  const n = text.length;
  const out = new Array(n);
  const strings = [];
  let i = 0;

  while (i < n) {
    const ch = text[i];
    const next = text[i + 1];

    // Line comment
    if (ch === '/' && next === '/') {
      while (i < n && text[i] !== '\n') { out[i] = ' '; i++; }
      continue;
    }

    // Nested block comment
    if (ch === '/' && next === '*') {
      let depth = 1;
      out[i] = ' '; out[i + 1] = ' '; i += 2;
      while (i < n && depth > 0) {
        if (text[i] === '/' && text[i + 1] === '*') {
          depth++; out[i] = ' '; out[i + 1] = ' '; i += 2;
        } else if (text[i] === '*' && text[i + 1] === '/') {
          depth--; out[i] = ' '; out[i + 1] = ' '; i += 2;
        } else {
          out[i] = text[i] === '\n' ? '\n' : ' ';
          i++;
        }
      }
      continue;
    }

    // Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
    if ((ch === 'r' || ((ch === 'b' || ch === 'c') && next === 'r')) && !isIdentChar(text[i - 1])) {
      const start = i;
      let j = ch === 'r' ? i + 1 : i + 2;
      let hashes = 0;
      while (j < n && text[j] === '#') { hashes++; j++; }
      if (j < n && text[j] === '"') {
        const contentStart = j + 1;
        j = contentStart;
        while (j < n) {
          if (text[j] === '"') {
            let k = 0;
            while (k < hashes && text[j + 1 + k] === '#') k++;
            if (k === hashes) {
              const end = j + 1 + hashes;
              strings.push({ value: text.slice(contentStart, j), start, end });
              for (let p = start; p < end; p++) out[p] = text[p];
              i = end;
              break;
            }
          }
          j++;
        }
        if (i > start) continue;
        // Unterminated raw string: copy remainder cleanly
        for (let p = start; p < n; p++) out[p] = text[p];
        break;
      }
    }

    // Standard / byte / C string literal: "...", b"...", c"..."
    if (ch === '"' || ((ch === 'b' || ch === 'c') && next === '"' && !isIdentChar(text[i - 1]))) {
      const start = i;
      let j = ch === '"' ? i + 1 : i + 2;
      let value = '';
      while (j < n) {
        if (text[j] === '\\' && j + 1 < n) {
          const esc = text[j + 1];
          if (esc === 'n') value += '\n';
          else if (esc === 'r') value += '\r';
          else if (esc === 't') value += '\t';
          else value += esc;
          j += 2;
          continue;
        }
        if (text[j] === '"') { j++; break; }
        value += text[j];
        j++;
      }
      strings.push({ value, start, end: j });
      for (let p = start; p < j; p++) out[p] = text[p];
      i = j;
      continue;
    }

    // Char literal (not a lifetime like &'a): 'x' or '\x'
    if (ch === '\'') {
      if (next === '\\' && i + 3 < n && text[i + 3] === '\'') {
        for (let p = 0; p < 4; p++) out[i + p] = text[i + p];
        i += 4;
        continue;
      }
      if (next && next !== '\'' && i + 2 < n && text[i + 2] === '\'') {
        for (let p = 0; p < 3; p++) out[i + p] = text[i + p];
        i += 3;
        continue;
      }
    }

    out[i] = ch;
    i++;
  }

  return { cleaned: out.join(''), strings };
}

/** Find matching closing delimiter for `(`, `[`, or `{`, skipping string tokens. */
function findBalancedEnd(cleaned, openIdx, strings) {
  const open = cleaned[openIdx];
  const close = open === '(' ? ')' : open === '[' ? ']' : open === '{' ? '}' : null;
  if (!close) return -1;

  // Map string start -> end for O(1) skips while walking delimiters.
  const strByStart = new Map();
  for (const s of strings) {
    if (s.start >= openIdx) strByStart.set(s.start, s.end);
  }

  let depth = 0;
  let i = openIdx;
  while (i < cleaned.length) {
    const skipTo = strByStart.get(i);
    if (skipTo !== undefined) { i = skipTo; continue; }
    const c = cleaned[i];
    if (c === open) depth++;
    else if (c === close) {
      depth--;
      if (depth === 0) return i;
    }
    i++;
  }
  return -1;
}

/**
 * Parse Cargo.toml build-relevant fields (`[package].build`, `[package].links`).
 */
function parseBuildConfig(artifactToml) {
  if (!artifactToml || typeof artifactToml !== 'string') {
    return { buildField: undefined, links: null };
  }
  try {
    const doc = parse(artifactToml);
    const pkg = doc.package || doc.project;
    if (!pkg || typeof pkg !== 'object') return { buildField: undefined, links: null };
    let buildField;
    if (pkg.build === false) buildField = false;
    else if (typeof pkg.build === 'string') buildField = normalizeRelPath(pkg.build) || undefined;
    const links = typeof pkg.links === 'string' ? pkg.links : null;
    return { buildField, links };
  } catch {
    return { buildField: undefined, links: null };
  }
}

/**
 * Resolve string literals inside a macro/call slice, supporting
 * `concat!(env!("CARGO_MANIFEST_DIR"), "/...")` and plain literals.
 */
function resolveExprPaths(slice, sliceStart, strings, baseDir) {
  if (/\benv\s*!\s*\(\s*"OUT_DIR"\s*\)/.test(slice)) return [];
  const inner = strings.filter((s) => s.start >= sliceStart && s.end <= sliceStart + slice.length);
  if (inner.length === 0) return [];

  const manifestIdx = inner.findIndex((s) => s.value === 'CARGO_MANIFEST_DIR');
  if (manifestIdx !== -1 && /\benv\s*!\s*\(\s*"CARGO_MANIFEST_DIR"\s*\)/.test(slice)) {
    const tail = inner.slice(manifestIdx + 1).map((s) => s.value).join('').replace(/^\/+/, '');
    const norm = normalizeRelPath(tail, '');
    return norm ? [norm] : [];
  }

  if (/\bconcat\s*!/.test(slice)) {
    const joined = inner.map((s) => s.value).join('');
    const norm = normalizeRelPath(joined, baseDir);
    return norm ? [norm] : [];
  }

  const out = [];
  for (const s of inner) {
    const norm = normalizeRelPath(s.value, baseDir);
    if (norm) out.push(norm);
  }
  return out;
}

/**
 * Analyse Rust sources + Cargo.toml in a crate to determine which non-Rust
 * files are reachable from `build.rs` (or custom `[package].build`), Cargo.toml
 * build fields, or `include_bytes!`/`include_str!`/`include!` macros.
 *
 * @param {object} params
 * @param {Map<string,string>|Object<string,string>} params.rustSources  crate-rel .rs -> text
 * @param {string|null} [params.artifactToml]
 * @param {Iterable<string>} params.cratePaths  all crate-relative paths
 * @returns {{buildInputs:Map<string,{kind:string,from:string}>, buildScript:string|null}}
 */
function analyzeBuildInputs({ rustSources, artifactToml = null, cratePaths }) {
  const pathSet = new Set();
  const dirToFiles = new Map();
  for (const p of cratePaths || []) {
    const norm = normalizeRelPath(p);
    if (!norm || AUTO_GENERATED.has(norm)) continue;
    pathSet.add(norm);
    let dir = path.posix.dirname(norm);
    while (dir && dir !== '.') {
      if (!dirToFiles.has(dir)) dirToFiles.set(dir, []);
      dirToFiles.get(dir).push(norm);
      const parent = path.posix.dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
  }

  const sources = rustSources instanceof Map
    ? rustSources
    : new Map(Object.entries(rustSources || {}));

  const { buildField } = parseBuildConfig(artifactToml);
  const buildScript = buildField === false
    ? null
    : (typeof buildField === 'string' ? buildField : 'build.rs');

  const buildInputs = new Map();
  const mark = (rel, kind, from) => {
    if (!rel || !pathSet.has(rel) || AUTO_GENERATED.has(rel)) return;
    if (rel.toLowerCase().endsWith('.rs')) return;
    if (!buildInputs.has(rel)) buildInputs.set(rel, { kind, from });
  };
  const markDirBuildFiles = (dir, kind, from) => {
    const files = dir === '.'
      ? [...pathSet]
      : (dirToFiles.get(dir) || []);
    for (const f of files) {
      if (!isDocFile(f) && isBuildInputExt(f)) mark(f, kind, from);
    }
  };

  // Identify build script files (primary build script + sibling build/*.rs helpers).
  const buildScriptFiles = new Set();
  if (buildScript) {
    if (sources.has(buildScript)) buildScriptFiles.add(buildScript);
    const buildDir = path.posix.dirname(buildScript);
    for (const rel of sources.keys()) {
      if (rel === buildScript) continue;
      if (buildScript === 'build.rs' && rel.startsWith('build/')) buildScriptFiles.add(rel);
      else if (buildDir !== '.' && buildDir !== 'src' && rel.startsWith(`${buildDir}/`)) {
        buildScriptFiles.add(rel);
      }
    }
  }

  // Pass 1: scan all .rs files for include_bytes! / include_str! / include!.
  const tokenized = new Map();
  for (const [rel, text] of sources) {
    const tok = tokenizeRust(text);
    tokenized.set(rel, tok);
    scanIncludeMacros(rel, tok, mark);
  }

  // Pass 2: scan build script files for cc::Build, Command::new, rerun-if-changed,
  // filesystem reads, and build-extension file/directory literals.
  for (const rel of buildScriptFiles) {
    const tok = tokenized.get(rel);
    if (!tok) continue;
    scanBuildScript(rel, tok, { pathSet, dirToFiles, mark, markDirBuildFiles });
  }

  return { buildInputs, buildScript };
}

function scanIncludeMacros(rel, { cleaned, strings }, mark) {
  const dir = path.posix.dirname(rel);
  const baseDir = dir === '.' ? '' : dir;
  const re = /\b(include_bytes|include_str|include)\s*!/g;
  let m;
  while ((m = re.exec(cleaned)) !== null) {
    const macro = m[1];
    // Ignore rustdoc attributes: #[doc = include_str!("../README.md")]
    const before = cleaned.slice(Math.max(0, m.index - 80), m.index);
    if (macro === 'include_str' && /#\s*!?\s*\[\s*(?:cfg_attr\s*\([^,]+,\s*)?doc\s*=\s*$/.test(before)) {
      continue;
    }
    let openIdx = m.index + m[0].length;
    while (openIdx < cleaned.length && /\s/.test(cleaned[openIdx])) openIdx++;
    const closeIdx = findBalancedEnd(cleaned, openIdx, strings);
    if (closeIdx === -1) continue;

    const slice = cleaned.slice(openIdx, closeIdx + 1);
    for (const p of resolveExprPaths(slice, openIdx, strings, baseDir)) {
      mark(p, `${macro}!`, rel);
    }
  }
}

function scanBuildScript(rel, { cleaned, strings }, { pathSet, dirToFiles, mark, markDirBuildFiles }) {
  // 1. cc::Build / gcc::Build / cmake::Config / bindgen calls.
  const ccFileRe = /\.\s*(?:files?|objects?|asm_file|header)\s*\(/g;
  let m;
  while ((m = ccFileRe.exec(cleaned)) !== null) {
    const openIdx = m.index + m[0].length - 1;
    const closeIdx = findBalancedEnd(cleaned, openIdx, strings);
    if (closeIdx === -1) continue;
    const slice = cleaned.slice(openIdx, closeIdx + 1);
    for (const p of resolveExprPaths(slice, openIdx, strings, '')) {
      mark(p, 'cc::Build', rel);
    }
  }

  const ccDirRe = /(?:\.\s*includes?|cmake\s*::\s*Config\s*::\s*new)\s*\(/g;
  while ((m = ccDirRe.exec(cleaned)) !== null) {
    const openIdx = m.index + m[0].length - 1;
    const closeIdx = findBalancedEnd(cleaned, openIdx, strings);
    if (closeIdx === -1) continue;
    for (const s of strings) {
      if (s.start < openIdx || s.end > closeIdx) continue;
      if (s.value === '.' || s.value === './') markDirBuildFiles('.', 'cc::Build', rel);
      else {
        const norm = normalizeRelPath(s.value, '');
        if (norm && dirToFiles.has(norm)) markDirBuildFiles(norm, 'cc::Build', rel);
        else if (norm && pathSet.has(norm)) mark(norm, 'cc::Build', rel);
      }
    }
  }

  // 2. Command::new(...) chains (.arg / .args / .current_dir) up to statement end.
  const cmdRe = /\bCommand\s*::\s*new\s*\(/g;
  while ((m = cmdRe.exec(cleaned)) !== null) {
    const start = m.index;
    let end = cleaned.indexOf(';', start);
    if (end === -1) end = Math.min(cleaned.length, start + 600);
    const stmt = cleaned.slice(start, end);
    const stmtStrings = strings.filter((s) => s.start >= start && s.end <= end);

    // Optional .current_dir("...") scopes relative .arg() paths too.
    const dirs = [''];
    const cdMatch = stmt.match(/\.\s*current_dir\s*\(\s*(?:Path\s*::\s*new\s*\(\s*)?"([^"]+)"\s*\)?\s*\)/);
    if (cdMatch) {
      const cd = normalizeRelPath(cdMatch[1], '');
      if (cd) dirs.push(cd);
    }

    for (const s of stmtStrings) {
      for (const base of dirs) {
        const norm = normalizeRelPath(s.value, base);
        if (norm && pathSet.has(norm) && !isDocFile(norm)) {
          mark(norm, 'Command::new', rel);
        }
      }
    }
  }

  // 3. Explicit fs/Path reads inside build script.
  const ioRe = /\b(?:fs\s*::\s*(?:read|read_to_string|copy)|File\s*::\s*open|Path\s*::\s*new|PathBuf\s*::\s*from)\s*\(/g;
  while ((m = ioRe.exec(cleaned)) !== null) {
    const openIdx = m.index + m[0].length - 1;
    const closeIdx = findBalancedEnd(cleaned, openIdx, strings);
    if (closeIdx === -1) continue;
    const slice = cleaned.slice(openIdx, closeIdx + 1);
    for (const p of resolveExprPaths(slice, openIdx, strings, '')) {
      if (!isDocFile(p)) mark(p, 'build-fs', rel);
    }
  }

  // 4. cargo:rerun-if-changed directives and direct build-input string literals
  //    (catches variable-indirected arrays like `const SRCS = &["csrc/a.c"]` and
  //    `Path::new("csrc").join("a.c")`).
  const hasDirTrigger = BUILD_DIR_TRIGGERS.test(cleaned);
  const literalDirs = [];
  const unresolvedBuildLits = [];

  for (const s of strings) {
    const rerun = s.value.match(/^cargo::?rerun-if-changed=(.+)$/);
    if (rerun) {
      const norm = normalizeRelPath(rerun[1], '');
      if (norm) {
        if (pathSet.has(norm) && !isDocFile(norm)) mark(norm, 'rerun-if-changed', rel);
        else if (dirToFiles.has(norm)) markDirBuildFiles(norm, 'rerun-if-changed', rel);
      }
      continue;
    }

    const norm = normalizeRelPath(s.value, '');
    if (!norm) continue;

    if (dirToFiles.has(norm)) {
      literalDirs.push(norm);
      if (hasDirTrigger) markDirBuildFiles(norm, 'build.rs', rel);
    }

    if (pathSet.has(norm) && isBuildInputExt(norm)) {
      mark(norm, inferBuildKind(cleaned), rel);
    } else if (isBuildInputExt(norm)) {
      unresolvedBuildLits.push(norm);
    }
  }

  // Pair partial literals with directory literals in the same build script
  // (e.g. `Path::new("csrc").join("helper.c")`).
  for (const part of unresolvedBuildLits) {
    for (const dir of literalDirs) {
      const joined = normalizeRelPath(part, dir);
      if (joined && pathSet.has(joined)) mark(joined, inferBuildKind(cleaned), rel);
    }
  }
}

function inferBuildKind(cleaned) {
  if (/\b(?:cc|gcc)\s*::\s*Build\b/.test(cleaned)) return 'cc::Build';
  if (/\bCommand\s*::\s*new\b/.test(cleaned)) return 'Command::new';
  return 'build.rs';
}

/**
 * Collect Rust sources and Cargo.toml from an extracted crate directory and
 * run `analyzeBuildInputs`. Shared by `scanner.js` and `inspect.js`.
 */
function scanCrateBuildInputs(crateRoot, crateFiles, prefix) {
  const cratePaths = [];
  const rustSources = new Map();
  for (const full of crateFiles.keys()) {
    const rel = full.startsWith(prefix) ? full.slice(prefix.length) : full;
    if (!rel) continue;
    cratePaths.push(rel);
    if (rel.toLowerCase().endsWith('.rs')) {
      try {
        rustSources.set(rel, fs.readFileSync(path.join(crateRoot, rel), 'utf8'));
      } catch { /* unreadable file is skipped */ }
    }
  }

  let artifactToml = null;
  try {
    artifactToml = fs.readFileSync(path.join(crateRoot, 'Cargo.toml'), 'utf8');
  } catch { /* missing Cargo.toml handled by manifest lane */ }

  const analysis = analyzeBuildInputs({ rustSources, artifactToml, cratePaths });
  return { ...analysis, artifactToml };
}

/**
 * Confirm blob-SHA content suspects against remote git blobs (filtering out
 * benign CRLF / trailing-newline noise on text files, while accepting binary
 * blob-SHA divergence directly without lossy UTF-8 decoding).
 *
 * Shared by `scanner.js` and `inspect.js` so confirmation semantics never drift.
 */
async function confirmContentSuspects({ suspects, crateRoot, gitPrefix, fetchRemote }) {
  const confirmed = [];
  let rateLimited = false;
  for (const s of suspects || []) {
    const localPath = path.join(crateRoot, s.rel);
    let localBuf;
    try { localBuf = fs.readFileSync(localPath); } catch { continue; }

    const { flag, detail } = classifySuspect(s);

    if (s.binary || isBinaryBuffer(localBuf, s.rel)) {
      confirmed.push({ suspect: s, flag, detail, binary: true, local: null, remote: null });
      continue;
    }

    const local = localBuf.toString('utf8');
    const gitPath = gitPrefix ? `${gitPrefix}/${s.rel}` : s.rel;
    let remote = null;
    try {
      remote = await fetchRemote(gitPath);
    } catch (e) {
      if (e && e.rateLimited) {
        rateLimited = true;
        break;
      }
      continue;
    }
    if (remote != null && normalizeSource(remote) !== normalizeSource(local)) {
      confirmed.push({ suspect: s, flag, detail, binary: false, local, remote });
    }
  }
  return { confirmed, rateLimited };
}

function classifySuspect(s) {
  if (s.isBuildRs) return { flag: 'BUILD_RS_MODIFIED', detail: undefined };
  if (s.isBuildInput) {
    const via = s.buildInput ? ` referenced by ${s.buildInput.from} (${s.buildInput.kind})` : '';
    return {
      flag: 'BUILD_INPUT_DRIFT',
      detail: `build input${via} differs between the published crate and git`,
    };
  }
  if (s.isAsset) {
    return {
      flag: 'ASSET_DRIFT',
      detail: 'non-Rust file differs between the published crate and git (not statically linked from build.rs)',
    };
  }
  return { flag: 'SOURCE_MODIFIED', detail: undefined };
}

module.exports = {
  AUTO_GENERATED,
  BINARY_EXTS,
  BUILD_INPUT_EXTS,
  BUILD_INPUT_BASENAMES,
  DOC_EXTS,
  normalizeSource,
  isDocFile,
  isBuildInputExt,
  isBinaryBuffer,
  normalizeRelPath,
  tokenizeRust,
  parseBuildConfig,
  analyzeBuildInputs,
  scanCrateBuildInputs,
  confirmContentSuspects,
  classifySuspect,
};
