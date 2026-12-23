'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { parseManifest } = require('../src/manifests.js');
const { rank, command, compareVersions, cvss3, severityOf, fixFor } = require('../src/rank.js');
const { lookUp } = require('../src/osv.js');
const { sample } = require('../src/sample.js');
const RECORDS = require('./osv-records.json'); // shortened copies of real OSV records

const names = (r) => r.packages.map((p) => `${p.name}@${p.version}`);
const fake = (calls = []) => async (url, options) => {
  calls.push(url);
  const ok = (data) => ({ ok: true, json: async () => data });
  if (url.endsWith('querybatch')) {
    return ok({ results: JSON.parse(options.body).queries.map((q) => ({ vulns: Object.values(RECORDS).filter((v) => v.affected[0].package.name === q.package.name).map((v) => ({ id: v.id })) })) });
  }
  return ok(RECORDS[decodeURIComponent(url.split('/').pop())]);
};

test('reads package-lock.json, with direct and development packages', () => {
  const r = parseManifest(sample);
  const by = Object.fromEntries(r.packages.map((p) => [p.name, p]));
  assert.equal(r.kind, 'package-lock.json');
  assert.deepEqual([by.lodash.direct, by.minimist.direct, by.semver.dev], [true, false, true]);
});
test('reads nested and scoped packages, and joins duplicates', () => {
  const r = parseManifest(JSON.stringify({ lockfileVersion: 3, packages: { '': { dependencies: { '@a/b': '1' } }, 'node_modules/@a/b': { version: '1.0.0' }, 'node_modules/x/node_modules/@a/b': { version: '1.0.0', dev: true }, 'node_modules/x/node_modules/y': { version: '2.0.0' }, 'packages/own': { version: '1.0.0' }, 'node_modules/own': { link: true } } }));
  assert.deepEqual(names(r), ['@a/b@1.0.0', 'y@2.0.0']);
  assert.deepEqual([r.packages[0].direct, r.packages[0].dev], [true, false]);
});
test('reads old lock files', () => {
  assert.deepEqual(names(parseManifest('{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}}}}')), ['a@1.0.0', 'b@2.0.0']);
});
test('package.json uses the lowest version allowed and lists what it cannot read', () => {
  const r = parseManifest('{"dependencies":{"a":"^1.2","b":"git+https://x","c":"1.x || 2.x"},"devDependencies":{"d":"~3.1.4"}}');
  assert.deepEqual(names(r), ['a@1.2.0', 'd@3.1.4']);
  assert.equal(r.exact, false);
  assert.equal(r.skipped.length, 2);
});
test('reads requirements.txt and go.mod', () => {
  const py = parseManifest('# web\nJinja2==2.10 ; python_version > "3"\nzope.interface[test]==5.0  # why\nflask>=1.0\n-r other.txt\n');
  assert.deepEqual(names(py), ['jinja2@2.10', 'zope-interface@5.0']);
  assert.deepEqual(py.skipped, ['flask>=1.0']);
  const go = parseManifest('module x\n\ngo 1.21\n\nrequire (\n\tgolang.org/x/text v0.3.5\n\tgolang.org/x/net v0.1.0 // indirect\n)\nrequire a.b/c v1.0.0\n');
  assert.deepEqual(names(go), ['golang.org/x/text@0.3.5', 'golang.org/x/net@0.1.0', 'a.b/c@1.0.0']);
  assert.equal(go.packages[1].direct, false);
});
test('explains files it cannot use', () => {
  assert.throws(() => parseManifest('{"a":'), /damaged/);
  assert.throws(() => parseManifest('{"a":1}'), /No dependencies/);
  assert.throws(() => parseManifest('hello there'), /exact versions/);
});
test('compares versions as numbers, with early releases first', () => {
  const sorted = ['1.0.0-alpha', '1.0.0-alpha.1', '1.0.0-beta.2', '1.0.0-beta.11', '1.0.0', '1.9.0', '1.10.0', '2'];
  assert.deepEqual([...sorted].reverse().sort(compareVersions), sorted);
  assert.equal(compareVersions('1.0', '1.0.0'), 0);
  assert.ok(compareVersions('2.0rc1', '2.0') < 0);
});
test('CVSS scores match published examples', () => {
  assert.equal(cvss3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), 9.8);
  assert.equal(cvss3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'), 10);
  assert.equal(cvss3('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'), 6.1);
  assert.equal(cvss3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N'), 0);
  assert.equal(severityOf({}), 'unknown');
});
test('our scores agree with the severity OSV publishes', () => {
  for (const v of Object.values(RECORDS)) assert.equal(severityOf({ severity: v.severity }), severityOf(v), v.id);
});
test('picks the fix for the release line in use', () => {
  const v = RECORDS['GHSA-c2qf-rxjj-qqgw'];
  const at = (version) => fixFor(v, { ecosystem: 'npm', name: 'semver', version });
  assert.deepEqual([at('7.3.5'), at('6.1.0'), at('5.0.0'), at('7.5.2')], ['7.5.2', '6.3.1', '5.7.2', null]);
});
test('ranks the sample project correctly', async () => {
  const { packages } = parseManifest(sample);
  const rows = rank(packages, await lookUp(packages, null, fake()));
  assert.deepEqual(rows.map((r) => [r.name, r.when, r.target]), [['minimist', 'now', '1.2.6'], ['lodash', 'now', '4.18.0'], ['semver', 'soon', '7.8.6']]);
  assert.equal(command(rows[1]), 'npm install lodash@4.18.0');
  assert.equal(command(rows[0]), ''); // comes in through another package
});
test('one flaw listed under two names is counted once, and withdrawn ones are dropped', () => {
  const a = { id: 'GHSA-1', aliases: ['CVE-1'], affected: [] };
  const list = [a, { id: 'PYSEC-1', aliases: ['CVE-1'], summary: 'Bad', affected: [] }, { id: 'X-2', withdrawn: '2024-01-01' }];
  const [row] = rank([{ ecosystem: 'PyPI', name: 'p', version: '1' }], () => list);
  assert.equal(row.vulns.length, 1);
  assert.equal(row.vulns[0].summary, 'Bad');
});
test('crafted names never reach the command', () => {
  for (const name of ['a; rm -rf /', '$(x)', '--registry=evil', 'a b', '"']) assert.equal(command({ ecosystem: 'npm', name, target: '1.0.0', direct: true }), '', name);
});
test('follows extra pages, and any failure stops the lookup', async () => {
  const pkg = { ecosystem: 'npm', name: 'a', version: '1.0.0' };
  const tokens = [];
  const paged = async (url, o) => ({ ok: true, json: async () => {
    if (!url.endsWith('querybatch')) return { id: url.split('/').pop() };
    const t = JSON.parse(o.body).queries[0].page_token;
    tokens.push(t);
    return { results: [t ? { vulns: [{ id: 'B' }] } : { vulns: [{ id: 'A' }], next_page_token: 'n' }] };
  } });
  assert.equal((await lookUp([pkg], null, paged))(pkg).length, 2);
  assert.deepEqual(tokens, [undefined, 'n']);
  await assert.rejects(lookUp([pkg], null, async () => ({ ok: false, status: 500 })), /500/);
  await assert.rejects(lookUp([pkg], null, async () => ({ ok: true, json: async () => ({ results: [] }) })), /incomplete/);
});
