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

test('next is pinned exactly to 16.5.3 in package.json', () => {
  assert.match(String(pkg.dependencies.next), /^(?:\^|~)?16\.5\.3$/);
});

test('next resolves to exactly 16.5.3 in package-lock.json', () => {
  assert.strictEqual(lock.packages['node_modules/next'].version, '16.5.3');
});

test('eslint-config-next is pinned exactly to 16.5.3 in package.json', () => {
  assert.match(String(pkg.devDependencies['eslint-config-next']), /^16\.5\.3$/);
});

test('eslint-config-next resolves to exactly 16.5.3 in package-lock.json', () => {
  assert.strictEqual(lock.packages['node_modules/eslint-config-next'].version, '16.5.3');
});
