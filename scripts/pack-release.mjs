import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
const dir = resolve('.release');
mkdirSync(dir, { recursive: true });
const [pack] = JSON.parse(execFileSync('npm', [
  'pack', '--ignore-scripts', '--json', '--pack-destination', dir,
], { encoding: 'utf8' }));
assert.equal(pack.name, pkg.name);
assert.equal(pack.version, pkg.version);
const files = new Set(pack.files.map(file => file.path));
const required = ['README.md', 'LICENSE', 'TRADEMARKS.md', 'package.json', ...pkg.files.filter(path => path !== 'dist')];
for (const path of required) assert(files.has(path), 'Missing ' + path);
for (const path of files) {
  assert(required.includes(path) || /^dist\/[\w/-]+(?:\.d\.ts|\.js)$/.test(path), 'Unexpected ' + path);
}
const imports = [];
for (const [path, entry] of Object.entries(pkg.exports)) {
  for (const file of [entry.types, entry.import ?? entry.default]) {
    assert(files.has(file.slice(2)), 'Missing export ' + file);
  }
  imports.push(pkg.name + path.slice(1));
}

const archive = join(dir, 'package.tgz');
renameSync(join(dir, pack.filename), archive);
const cwd = mkdtempSync(join(tmpdir(), 'package-check-'));
try {
  writeFileSync(join(cwd, 'package.json'), JSON.stringify({ private: true, type: 'module' }));
  execFileSync('npm', ['install', '--ignore-scripts', '--no-audit', '--no-fund', archive], { cwd, stdio: 'inherit' });
  execFileSync(process.execPath, ['--input-type=module', '--eval',
    'for (const specifier of process.argv.slice(1)) await import(specifier)', ...imports],
    { cwd, stdio: 'inherit' });
  console.log('Loaded', imports.length, 'public entry points from', pack.id);
} finally {
  rmSync(cwd, { recursive: true, force: true });
}
