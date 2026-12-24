const { test } = require('node:test');
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert');

const pkg = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8')
);
const lock = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', 'package-lock.json'), 'utf8')
);

function lockedVersion(name) {
  const entry = lock.packages[`node_modules/${name}`];
  assert.ok(entry, `${name} is missing from package-lock.json`);
  return entry.version;
}

function atLeast(version, minimum) {
  const got = version.split('.').map(Number);
  const want = minimum.split('.').map(Number);
  for (let i = 0; i < 3; i += 1) {
    if (got[i] !== want[i]) return got[i] > want[i];
  }
  return true;
}

test('next is pinned exactly to 16.5.3 in package.json', () => {
  assert.match(String(pkg.dependencies.next), /^(?:\^|~)?16\.5\.3$/);
});

test('next resolves to exactly 16.5.3 in package-lock.json', () => {
  assert.strictEqual(lockedVersion('next'), '16.5.3');
});

test('eslint-config-next is pinned exactly to 16.5.3 in package.json', () => {
  assert.match(String(pkg.devDependencies['eslint-config-next']), /^16\.5\.3$/);
});

test('eslint-config-next resolves to exactly 16.5.3 in package-lock.json', () => {
  assert.strictEqual(lockedVersion('eslint-config-next'), '16.5.3');
});

test('nanoid resolves to at least 3.3.18 (the patched version)', () => {
  const version = lockedVersion('nanoid');
  assert.ok(atLeast(version, '3.3.18'), `nanoid ${version} < 3.3.18`);
});

test('source-map-js resolves to at least 1.2.2 (the patched version)', () => {
  const version = lockedVersion('source-map-js');
  assert.ok(atLeast(version, '1.2.2'), `source-map-js ${version} < 1.2.2`);
});
