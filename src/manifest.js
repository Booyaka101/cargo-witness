'use strict';
const { parse } = require('smol-toml');
const { pushFlag } = require('./differ');
const { normalizeRelPath } = require('./build-inputs');

/**
 * Manifest lane — semantic comparison of the published artifact's Cargo.toml
 * against the git tree's manifest:
 *   1. Dependency names declared only in the artifact (DEP_INJECTED, high —
 *      the arrayref@0.3.10 pattern).
 *   2. Dependency source changes (git / path / registry / registry-index drift,
 *      allowing cargo package's benign stripping of path/git when version is
 *      present) -> MANIFEST_DRIFT (high).
 *   3. Security-critical manifest fields: [package].build (normalising cargo
 *      package's auto-written build = "build.rs" / build = false),
 *      [lib].proc-macro, and [package].links -> MANIFEST_DRIFT (high).
 *   4. [features] additions or extended target sets -> MANIFEST_FEATURE_DRIFT
 *      (medium).
 *
 * Every unknown suppresses rather than guessing: truncated tree, manifest that
 * fails to parse on either side, unfetchable git manifest, unresolvable
 * workspace inheritance, or a git-side manifest that is not this crate's
 * ([package].name mismatch). The reason is returned in `skipped`.
 */

const DEP_KINDS = [
  'dependencies',
  'build-dependencies', 'build_dependencies',
  'dev-dependencies', 'dev_dependencies',
];

function extractDepSource(val) {
  if (!val || typeof val !== 'object' || Array.isArray(val)) {
    return {
      version: typeof val === 'string' ? val : null,
      git: null, branch: null, tag: null, rev: null,
      path: null, registry: null, registryIndex: null,
    };
  }
  return {
    version: typeof val.version === 'string' ? val.version : null,
    git: typeof val.git === 'string' ? val.git : null,
    branch: typeof val.branch === 'string' ? val.branch : null,
    tag: typeof val.tag === 'string' ? val.tag : null,
    rev: typeof val.rev === 'string' ? val.rev : null,
    path: typeof val.path === 'string' ? val.path : null,
    registry: typeof val.registry === 'string' ? val.registry : null,
    registryIndex: typeof val['registry-index'] === 'string' ? val['registry-index'] : null,
  };
}

function addDepSpec(map, name, spec) {
  let list = map.get(name);
  if (!list) { list = []; map.set(name, list); }
  list.push(spec);
}

/**
 * Parse a Cargo.toml into semantic dependency, build, proc-macro, links, and
 * feature metadata.
 *
 * The renamed form (`alias = { package = "real-name" }`) yields the real crate
 * name; `alias = { workspace = true }` entries land in `inherited` for the
 * caller to resolve against [workspace.dependencies].
 */
function parseManifestDeps(text) {
  const doc = parse(String(text));
  const names = new Set();
  const inherited = new Set();
  const depSpecs = new Map();
  const optionalDeps = new Set();

  // [project] is cargo's deprecated alias for [package].
  const pkgTable = doc.package || doc.project;
  const packageName =
    pkgTable && typeof pkgTable === 'object' && typeof pkgTable.name === 'string'
      ? pkgTable.name : null;

  let build = null;
  if (pkgTable && typeof pkgTable === 'object') {
    if (pkgTable.build === false) build = false;
    else if (typeof pkgTable.build === 'string') build = normalizeRelPath(pkgTable.build) || pkgTable.build;
  }
  const autobuild = !(pkgTable && typeof pkgTable === 'object' && pkgTable.autobuild === false);
  const links = pkgTable && typeof pkgTable === 'object' && typeof pkgTable.links === 'string'
    ? pkgTable.links : null;

  const libTable = doc.lib && typeof doc.lib === 'object' && !Array.isArray(doc.lib) ? doc.lib : null;
  const procMacro = !!(libTable && (libTable['proc-macro'] === true || libTable.proc_macro === true));

  const features = new Map();
  if (doc.features && typeof doc.features === 'object' && !Array.isArray(doc.features)) {
    for (const [feat, vals] of Object.entries(doc.features)) {
      if (Array.isArray(vals)) {
        features.set(feat, new Set(vals.filter((v) => typeof v === 'string')));
      }
    }
  }

  const collect = (tbl) => {
    if (tbl === undefined) return;
    if (tbl === null || typeof tbl !== 'object' || Array.isArray(tbl)) {
      throw new Error('dependency table is not a table');
    }
    for (const [key, val] of Object.entries(tbl)) {
      if (typeof val === 'string') {
        names.add(key);
        addDepSpec(depSpecs, key, extractDepSource(val));
      } else if (val && typeof val === 'object' && !Array.isArray(val)) {
        if (val.optional === true) optionalDeps.add(key);
        if (val.workspace === true) inherited.add(key);
        else {
          const real = typeof val.package === 'string' ? val.package : key;
          names.add(real);
          addDepSpec(depSpecs, real, extractDepSource(val));
        }
      } else throw new Error(`unrecognised dependency entry "${key}"`);
    }
  };

  for (const kind of DEP_KINDS) collect(doc[kind]);
  if (doc.target && typeof doc.target === 'object' && !Array.isArray(doc.target)) {
    for (const cfg of Object.values(doc.target)) {
      if (cfg && typeof cfg === 'object' && !Array.isArray(cfg)) {
        for (const kind of DEP_KINDS) collect(cfg[kind]);
      }
    }
  }

  let workspaceDeps = null;
  let workspaceDepSpecs = null;
  const ws = doc.workspace && doc.workspace.dependencies;
  if (ws && typeof ws === 'object' && !Array.isArray(ws)) {
    workspaceDeps = new Map();
    workspaceDepSpecs = new Map();
    for (const [key, val] of Object.entries(ws)) {
      const real = val && typeof val === 'object' && typeof val.package === 'string' ? val.package : key;
      workspaceDeps.set(key, real);
      workspaceDepSpecs.set(key, { name: real, spec: extractDepSource(val) });
    }
  }

  return {
    names, inherited, workspaceDeps, workspaceDepSpecs, packageName,
    depSpecs, optionalDeps, build, autobuild, procMacro, links, features,
  };
}

function hasSemanticSurface(m, hasArtifactBuildRs) {
  return m.names.size > 0
    || typeof m.build === 'string'
    || (m.build === null && m.autobuild && !!hasArtifactBuildRs)
    || m.procMacro
    || m.links !== null
    || m.features.size > 0;
}

function effectiveBuild(m, hasBuildRsFile) {
  if (m.build === false) return false;
  if (typeof m.build === 'string') return m.build;
  if (!m.autobuild) return false;
  return hasBuildRsFile ? 'build.rs' : false;
}

function depSourceCompatible(a, g) {
  if ((a.registry || null) !== (g.registry || null)) return false;
  if ((a.registryIndex || null) !== (g.registryIndex || null)) return false;

  if (a.git) {
    if (a.git !== g.git) return false;
    if ((a.rev || null) !== (g.rev || null)) return false;
    if ((a.tag || null) !== (g.tag || null)) return false;
    if ((a.branch || null) !== (g.branch || null)) return false;
  } else if (g.git && g.version === null) {
    return false;
  }

  if (a.path) {
    if (a.path !== g.path) return false;
  } else if (g.path && g.version === null) {
    return false;
  }

  return true;
}

function formatSource(s) {
  if (s.git) {
    const ref = s.rev ? `#${s.rev}` : s.tag ? `@${s.tag}` : s.branch ? `(${s.branch})` : '';
    return `git:${s.git}${ref}`;
  }
  if (s.path) return `path:${s.path}`;
  if (s.registry) return `registry:${s.registry}`;
  if (s.registryIndex) return `registry-index:${s.registryIndex}`;
  return 'crates.io';
}

function compareSemanticFields({ artifact, git, gitFiles, gitPrefix, hasArtifactBuildRs, flags }) {
  // 1. [package].build
  const gitHasBuildRs = gitFiles.has(gitPrefix ? `${gitPrefix}/build.rs` : 'build.rs');
  const gitBuild = effectiveBuild(git, gitHasBuildRs);
  if (typeof artifact.build === 'string' && artifact.build !== gitBuild) {
    pushFlag(flags, 'MANIFEST_DRIFT', 'package.build',
      `manifest [package].build is "${artifact.build}" in the published artifact (git: ${gitBuild || 'none'})`);
  } else if (git.build === false && artifact.build === null && artifact.autobuild && hasArtifactBuildRs) {
    pushFlag(flags, 'MANIFEST_DRIFT', 'package.build',
      'manifest removed [package].build = false while shipping build.rs in the published artifact');
  }

  // 2. [lib].proc-macro
  if (artifact.procMacro && !git.procMacro) {
    pushFlag(flags, 'MANIFEST_DRIFT', 'lib.proc-macro',
      'manifest enables [lib].proc-macro = true in the published artifact but not in git');
  }

  // 3. [package].links
  if (artifact.links && artifact.links !== git.links) {
    pushFlag(flags, 'MANIFEST_DRIFT', 'package.links',
      git.links
        ? `manifest [package].links changed from "${git.links}" to "${artifact.links}"`
        : `manifest declares [package].links = "${artifact.links}" in the published artifact but not in git`);
  }

  // 4. [features]
  for (const [feat, aTargets] of artifact.features) {
    if (!git.features.has(feat)) {
      if (git.optionalDeps.has(feat) && aTargets.size === 1 && aTargets.has(`dep:${feat}`)) continue;
      pushFlag(flags, 'MANIFEST_FEATURE_DRIFT', `features.${feat}`,
        `feature "${feat}" is declared in the published artifact but absent from git`);
      continue;
    }
    const gTargets = git.features.get(feat);
    const added = [...aTargets].filter((t) => !gTargets.has(t)).sort();
    if (added.length > 0) {
      pushFlag(flags, 'MANIFEST_FEATURE_DRIFT', `features.${feat}`,
        `feature "${feat}" adds [${added.join(', ')}] in the published artifact (absent in git)`);
    }
  }
}

/**
 * Run the manifest lane. `raw(path)` fetches a git blob's content at the
 * compared ref (null on 404); the repo-root Cargo.toml is fetched only when a
 * `workspace = true` entry actually needs it.
 *
 * @param {object} p
 * @param {string} p.name  the crate being scanned
 * @param {string} p.artifactToml  the published artifact's Cargo.toml text
 * @param {Map<string,string>} p.gitFiles  repo path -> blob sha (with .truncated)
 * @param {string} p.gitPrefix  resolved crate root inside the repo ('' = root)
 * @param {(path:string)=>Promise<string|null>} p.raw
 * @param {boolean} [p.hasArtifactBuildRs]  whether the artifact contains build.rs
 * @returns {Promise<{flags:Array, artifactDeps:string[], gitDeps:string[]|null, skipped:string|null}>}
 */
async function diffManifests({ name, artifactToml, gitFiles, gitPrefix, raw, hasArtifactBuildRs = false }) {
  const skip = (reason) => ({ flags: [], artifactDeps: null, gitDeps: null, skipped: reason });

  if (gitFiles.truncated) return skip('git tree is truncated, absence cannot be proven');

  let artifact;
  try {
    artifact = parseManifestDeps(artifactToml);
  } catch (e) {
    return skip(`artifact Cargo.toml failed to parse (${e.message})`);
  }
  // Artifact-side `workspace = true` should not survive `cargo package`; if one
  // does, dropping it only shrinks the artifact set (never a false flag).
  const artifactDeps = [...artifact.names].sort();
  if (!hasSemanticSurface(artifact, hasArtifactBuildRs)) {
    return { flags: [], artifactDeps, gitDeps: null, skipped: null };
  }

  const manifestPath = gitPrefix ? `${gitPrefix}/Cargo.toml` : 'Cargo.toml';
  if (!gitFiles.has(manifestPath)) return skip(`git tree has no Cargo.toml at ${manifestPath || '(root)'}`);

  let git;
  try {
    const text = await raw(manifestPath);
    if (text == null) return skip(`git-side ${manifestPath} could not be fetched`);
    git = parseManifestDeps(text);
  } catch (e) {
    if (e.rateLimited) throw e;
    return skip(`git-side ${manifestPath} could not be fetched (${e.message})`);
  }

  // The manifest at the resolved prefix must be THIS crate's: a mis-resolved
  // ref or prefix can land on a sibling crate's manifest or a virtual
  // workspace root (both observed on real crates), whose dependency set would
  // mass-flag every real dependency.
  if (git.packageName !== name) {
    return skip(git.packageName
      ? `git-side ${manifestPath} is the manifest of "${git.packageName}", not "${name}"`
      : `git-side ${manifestPath} has no [package] table (workspace root?)`);
  }

  const gitNames = new Set(git.names);
  const gitDepSpecs = new Map();
  for (const [k, specs] of git.depSpecs) gitDepSpecs.set(k, [...specs]);

  if (git.inherited.size > 0) {
    let rootDeps = git.workspaceDeps; // the crate may itself be the workspace root
    let rootSpecs = git.workspaceDepSpecs;
    if (gitPrefix && [...git.inherited].some((k) => !rootDeps || !rootDeps.has(k))) {
      try {
        const rootText = await raw('Cargo.toml');
        if (rootText == null) return skip('workspace root Cargo.toml could not be fetched');
        const root = parseManifestDeps(rootText);
        if (root.workspaceDeps) {
          rootDeps = new Map([...(root.workspaceDeps || []), ...(rootDeps || [])]);
        }
        if (root.workspaceDepSpecs) {
          rootSpecs = new Map([...(root.workspaceDepSpecs || []), ...(rootSpecs || [])]);
        }
      } catch (e) {
        if (e.rateLimited) throw e;
        return skip(`workspace root Cargo.toml could not be fetched (${e.message})`);
      }
    }
    for (const key of git.inherited) {
      if (!rootDeps || !rootDeps.has(key)) {
        return skip(`workspace inheritance for "${key}" could not be resolved`);
      }
      const real = rootDeps.get(key);
      gitNames.add(real);
      const wsEntry = rootSpecs && rootSpecs.get(key);
      if (wsEntry) addDepSpec(gitDepSpecs, real, wsEntry.spec);
    }
  }

  const flags = [];
  for (const dep of artifactDeps) {
    if (!gitNames.has(dep)) {
      pushFlag(flags, 'DEP_INJECTED', dep,
        'dependency declared in the published artifact but absent from the git source');
      continue;
    }
    const aSpecs = artifact.depSpecs.get(dep) || [];
    const gSpecs = gitDepSpecs.get(dep) || [];
    if (gSpecs.length > 0) {
      const drifted = aSpecs.find((a) => !gSpecs.some((g) => depSourceCompatible(a, g)));
      if (drifted) {
        const gitSummary = [...new Set(gSpecs.map(formatSource))].join(', ');
        pushFlag(flags, 'MANIFEST_DRIFT', `dep:${dep}`,
          `dependency "${dep}" source changed to ${formatSource(drifted)} (git: ${gitSummary})`);
      }
    }
  }

  compareSemanticFields({ artifact, git, gitFiles, gitPrefix, hasArtifactBuildRs, flags });

  return { flags, artifactDeps, gitDeps: [...gitNames].sort(), skipped: null };
}

module.exports = { parseManifestDeps, parseManifest: parseManifestDeps, diffManifests };
