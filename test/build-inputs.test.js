'use strict';
const assert = require('assert');
const {
  tokenizeRust,
  parseBuildConfig,
  analyzeBuildInputs,
  isDocFile,
  isBuildInputExt,
  isBinaryBuffer,
  normalizeRelPath,
} = require('../src/build-inputs');

let passed = 0;
function test(name, fn) {
  try { fn(); passed++; console.log(`  ok  ${name}`); }
  catch (e) { console.error(`  FAIL ${name}: ${e.message}`); process.exitCode = 1; }
}

// --- tokenizer --------------------------------------------------------------

test('tokenizeRust strips line + nested block comments while keeping strings', () => {
  const src = `
    // Command::new("sh").arg("commented.sh")
    /* outer /* nested "still_comment.c" */ still_outer */
    let a = "real/path.c";
    let b = r#"raw "quoted" scripts/run.sh"#;
    let c: &'a str = "ok.h";
    let ch = '\\'';
  `;
  const { cleaned, strings } = tokenizeRust(src);
  assert.ok(!cleaned.includes('commented.sh'));
  assert.ok(!cleaned.includes('still_comment.c'));
  assert.deepStrictEqual(
    strings.map((s) => s.value),
    ['real/path.c', 'raw "quoted" scripts/run.sh', 'ok.h']
  );
});

test('helpers classify docs, build extensions, binary buffers, and rel paths', () => {
  assert.strictEqual(isDocFile('README.md'), true);
  assert.strictEqual(isDocFile('LICENSE-MIT'), true);
  assert.strictEqual(isDocFile('docs/guide.txt'), true);
  assert.strictEqual(isDocFile('csrc/helper.c'), false);
  assert.strictEqual(isBuildInputExt('csrc/helper.c'), true);
  assert.strictEqual(isBuildInputExt('asm/boot.S'), true);
  assert.strictEqual(isBuildInputExt('scripts/setup.ps1'), true);
  assert.strictEqual(isBuildInputExt('CMakeLists.txt'), true);
  assert.strictEqual(isBuildInputExt('README.md'), false);
  assert.strictEqual(isBinaryBuffer(Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x00]), 'x'), true);
  assert.strictEqual(isBinaryBuffer(Buffer.from('int main() {}\n'), 'a.c'), false);
  assert.strictEqual(normalizeRelPath('./csrc\\foo.c'), 'csrc/foo.c');
  assert.strictEqual(normalizeRelPath('../escape.c'), null);
  assert.strictEqual(normalizeRelPath('/etc/passwd'), null);
});

// --- cc::Build / Command::new / include_*! ----------------------------------

test('cc::Build .file/.files/.include finds C/ASM/headers and ignores docs', () => {
  const r = analyzeBuildInputs({
    rustSources: {
      'build.rs': `
        fn main() {
          let extra = ["csrc/asm.S"];
          cc::Build::new()
            .file("csrc/helper.c")
            .files(&extra)
            .include("include")
            .compile("native");
        }
      `,
      'src/lib.rs': 'pub fn ok() {}',
    },
    cratePaths: [
      'build.rs', 'src/lib.rs',
      'csrc/helper.c', 'csrc/asm.S',
      'include/api.h', 'include/README.md',
      'README.md',
    ],
  });
  assert.strictEqual(r.buildScript, 'build.rs');
  assert.ok(r.buildInputs.has('csrc/helper.c'));
  assert.ok(r.buildInputs.has('csrc/asm.S'));
  assert.ok(r.buildInputs.has('include/api.h'));
  assert.strictEqual(r.buildInputs.has('include/README.md'), false);
  assert.strictEqual(r.buildInputs.has('README.md'), false);
});

test('Command::new tracks shell, python, powershell scripts and current_dir', () => {
  const r = analyzeBuildInputs({
    rustSources: {
      'build.rs': `
        use std::process::Command;
        fn main() {
          Command::new("sh").arg("scripts/setup.sh").status().unwrap();
          Command::new("python3").args(["-u", "tools/gen.py"]).status().unwrap();
          Command::new("powershell").current_dir("win").args(["-File", "build.ps1"]).status().unwrap();
        }
      `,
    },
    cratePaths: ['build.rs', 'scripts/setup.sh', 'tools/gen.py', 'win/build.ps1', 'README.md'],
  });
  assert.strictEqual(r.buildInputs.get('scripts/setup.sh').kind, 'Command::new');
  assert.strictEqual(r.buildInputs.get('tools/gen.py').kind, 'Command::new');
  assert.strictEqual(r.buildInputs.get('win/build.ps1').kind, 'Command::new');
  assert.strictEqual(r.buildInputs.has('README.md'), false);
});

test('include_bytes! and include_str! resolve relative to file and CARGO_MANIFEST_DIR', () => {
  const r = analyzeBuildInputs({
    rustSources: {
      'src/lib.rs': `
        #![doc = include_str!("../README.md")]
        #![cfg_attr(docsrs, doc = include_str!("../CHANGELOG.md"))]
        const PAYLOAD: &[u8] = include_bytes!("data/blob.bin");
        const CFG: &str = include_str!("../assets/table.txt");
        const ROOT_BLOB: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/root.dat"));
        include!(concat!(env!("OUT_DIR"), "/generated.rs"));
      `,
    },
    cratePaths: [
      'src/lib.rs', 'src/data/blob.bin', 'assets/table.txt',
      'assets/root.dat', 'README.md', 'CHANGELOG.md',
    ],
  });
  assert.strictEqual(r.buildInputs.get('src/data/blob.bin').kind, 'include_bytes!');
  assert.strictEqual(r.buildInputs.get('src/data/blob.bin').from, 'src/lib.rs');
  assert.strictEqual(r.buildInputs.get('assets/table.txt').kind, 'include_str!');
  assert.strictEqual(r.buildInputs.get('assets/root.dat').kind, 'include_bytes!');
  // rustdoc attributes must not create false positives
  assert.strictEqual(r.buildInputs.has('README.md'), false);
  assert.strictEqual(r.buildInputs.has('CHANGELOG.md'), false);
});

test('commented-out references in build.rs are ignored', () => {
  const r = analyzeBuildInputs({
    rustSources: {
      'build.rs': `
        // cc::Build::new().file("csrc/dead.c").compile("dead");
        /* Command::new("sh").arg("scripts/dead.sh"); */
        fn main() {}
      `,
    },
    cratePaths: ['build.rs', 'csrc/dead.c', 'scripts/dead.sh'],
  });
  assert.strictEqual(r.buildInputs.size, 0);
});

test('Path::new(dir).join(file) and rerun-if-changed directives are tracked', () => {
  const r = analyzeBuildInputs({
    rustSources: {
      'build.rs': `
        fn main() {
          println!("cargo::rerun-if-changed=vendor/extra.h");
          let p = std::path::Path::new("csrc").join("joined.c");
          cc::Build::new().file(p).compile("x");
        }
      `,
    },
    cratePaths: ['build.rs', 'csrc/joined.c', 'vendor/extra.h'],
  });
  assert.ok(r.buildInputs.has('csrc/joined.c'));
  assert.ok(r.buildInputs.has('vendor/extra.h'));
});

test('Cargo.toml [package].build custom path and build = false are honoured', () => {
  const custom = analyzeBuildInputs({
    artifactToml: '[package]\nname = "foo"\nversion = "1.0.0"\nbuild = "scripts/my_build.rs"\n',
    rustSources: {
      'scripts/my_build.rs': 'fn main() { cc::Build::new().file("csrc/a.c").compile("a"); }',
      'src/lib.rs': 'pub fn x() {}',
    },
    cratePaths: ['scripts/my_build.rs', 'csrc/a.c', 'src/lib.rs'],
  });
  assert.strictEqual(custom.buildScript, 'scripts/my_build.rs');
  assert.ok(custom.buildInputs.has('csrc/a.c'));

  const disabled = analyzeBuildInputs({
    artifactToml: '[package]\nname = "foo"\nversion = "1.0.0"\nbuild = false\n',
    rustSources: {
      'build.rs': 'fn main() { cc::Build::new().file("csrc/a.c").compile("a"); }',
      'src/lib.rs': 'const B: &[u8] = include_bytes!("payload.bin");',
    },
    cratePaths: ['build.rs', 'csrc/a.c', 'src/lib.rs', 'src/payload.bin'],
  });
  assert.strictEqual(disabled.buildScript, null);
  assert.strictEqual(disabled.buildInputs.has('csrc/a.c'), false);
  assert.strictEqual(disabled.buildInputs.has('src/payload.bin'), true);

  assert.deepStrictEqual(parseBuildConfig('not toml ['), { buildField: undefined, links: null });
});

test('split build/ helper modules are scanned alongside build.rs', () => {
  const r = analyzeBuildInputs({
    rustSources: {
      'build.rs': 'mod native; fn main() { native::compile(); }',
      'build/native.rs': 'pub fn compile() { cc::Build::new().file("csrc/sub.c").compile("sub"); }',
    },
    cratePaths: ['build.rs', 'build/native.rs', 'csrc/sub.c'],
  });
  assert.ok(r.buildInputs.has('csrc/sub.c'));
  assert.strictEqual(r.buildInputs.get('csrc/sub.c').from, 'build/native.rs');
});

console.log(`\n${passed} assertions passed.`);
console.log(process.exitCode ? 'SOME TESTS FAILED' : 'ALL TESTS PASSED');
