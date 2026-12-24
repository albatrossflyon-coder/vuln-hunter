const { test } = require('node:test');
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert');

const lock = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', 'package-lock.json'), 'utf8')
);

const nextVersion = lock.packages['node_modules/next'].version;
const nanoidVersion = lock.packages['node_modules/nanoid'].version;
const sourceMapJsVersion = lock.packages['node_modules/source-map-js'].version;

function gte(a, b) {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    if (pa[i] > pb[i]) return true;
    if (pa[i] < pb[i]) return false;
  }
  return true;
}

test('next is at least 16.4.5', () => {
  assert.ok(gte(nextVersion, '16.4.5'), `next ${nextVersion} is below 16.4.5`);
});

test('nanoid is at least 3.3.18', () => {
  assert.ok(gte(nanoidVersion, '3.3.18'), `nanoid ${nanoidVersion} is below 3.3.18`);
});

test('source-map-js is at least 1.2.2', () => {
  assert.ok(gte(sourceMapJsVersion, '1.2.2'), `source-map-js ${sourceMapJsVersion} is 1.2.1 or lower`);
});
