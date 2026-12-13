// Tests of test-shards.js (run in CI by the build job: `node --test scripts/ci/`; node is on the agents for the Angular build).
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { parseDiscovery, classOf, buildPlan, filterOf, compareTests } = require('./test-shards.js');

const names = (cls, n) => Array.from({ length: n }, (_, i) => `Ns.Sub.${cls}.Method${i}`);
const suite = [
  ...names('BigTests', 40),
  ...names('MidTests', 20),
  ...names('MidTestsExtra', 20),
  ...names('SmallA', 3),
  ...names('SmallB', 2),
  'Ns.Sub.TheoryTests.Case(a: 1, b: "x.y")',
  'Ns.Sub.TheoryTests.Case(a: 2, b: "x.y")',
  'Ns.Sub.Outer+Inner.Method',
];

test('parseDiscovery reads only the indented test lines', () => {
  const text = 'VSTest-Version 18.7.0 (arm64)\n\nThe following Tests are available:\n    A.B.C.M1\n    A.B.C.M2(x: 1)\n';
  assert.deepStrictEqual(parseDiscovery(text), ['A.B.C.M1', 'A.B.C.M2(x: 1)']);
});

test('classOf strips arguments, also when they hold dots', () => {
  assert.strictEqual(classOf('Ns.Sub.TheoryTests.Case(a: 1, b: "x.y")'), 'Ns.Sub.TheoryTests');
  assert.strictEqual(classOf('Ns.Sub.Outer+Inner.Method'), 'Ns.Sub.Outer+Inner');
});

test('every test is in exactly one shard, for several shard counts', () => {
  for (const n of [1, 2, 3, 5]) {
    const plan = buildPlan(suite, n);
    const all = plan.shards.flatMap((s) => s.tests).sort();
    assert.deepStrictEqual(all, [...suite].sort(), `shard count ${n}`);
    // a class is never split
    const seen = new Map();
    for (const s of plan.shards) for (const c of s.classes) {
      assert.ok(!seen.has(c), `class ${c} in two shards`);
      seen.set(c, s.index);
    }
  }
});

test('the plan is deterministic and independent of the discovery order', () => {
  const a = buildPlan(suite, 3);
  const b = buildPlan([...suite].reverse(), 3);
  assert.deepStrictEqual(a, b);
});

test('the shards are balanced', () => {
  const plan = buildPlan(suite, 3);
  const weights = plan.shards.map((s) => s.weight);
  assert.ok(Math.max(...weights) - Math.min(...weights) <= 150, `weights ${weights}`);
  // the unit test projects sit in exactly one shard
  assert.strictEqual(plan.shards.filter((s) => s.units).length, 1);
});

test('a class weight override moves work away from the heavy class', () => {
  const heavy = buildPlan(suite, 3, { classWeights: { 'Ns.Sub.SmallA': 500 }, unitTestsWeight: 0 });
  const alone = heavy.shards.find((s) => s.classes.includes('Ns.Sub.SmallA'));
  assert.strictEqual(alone.classes.length, 1, 'the overridden class gets a shard to itself');
  assert.strictEqual(alone.weight, 500);
});

test('the filter of a class does not select a class whose name only starts the same', () => {
  const filter = filterOf(['Ns.Sub.MidTests']);
  assert.strictEqual(filter, 'FullyQualifiedName~Ns.Sub.MidTests.');
  assert.ok(!'Ns.Sub.MidTestsExtra.Method1'.includes('Ns.Sub.MidTests.'));
  assert.ok('Ns.Sub.MidTests.Method1'.includes('Ns.Sub.MidTests.'));
});

test('an empty shard selects nothing instead of everything', () => {
  const plan = buildPlan(['A.B.C.M'], 3);
  const empty = plan.shards.filter((s) => s.classes.length === 0);
  assert.strictEqual(empty.length, 2);
  assert.ok(filterOf(empty[0].classes).includes('__no_test_in_this_shard__'));
});

test('an empty discovery list is refused', () => {
  assert.throws(() => buildPlan([], 3), /no test/);
});

test('compareTests finds missing and unexpected tests', () => {
  assert.deepStrictEqual(compareTests(['a', 'b'], ['b', 'a']), { missing: [], unexpected: [] });
  assert.deepStrictEqual(compareTests(['a', 'b'], ['a', 'c']), { missing: ['b'], unexpected: ['c'] });
  assert.deepStrictEqual(compareTests(['a', 'a'], ['a']), { missing: ['a'], unexpected: [] });
});

test('plan writes the files the pipeline reads', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shards-test-'));
  const list = path.join(dir, 'list.txt');
  fs.writeFileSync(list, 'header\n\n' + suite.map((n) => `    ${n}`).join('\n') + '\n');
  const out = path.join(dir, 'out');
  const { spawnSync } = require('child_process');
  const run = spawnSync(process.execPath, [path.join(__dirname, 'test-shards.js'), 'plan', list, '3', out], { encoding: 'utf8' });
  assert.strictEqual(run.status, 0, run.stderr);
  for (const i of [1, 2, 3]) {
    for (const ext of ['filter', 'tests', 'units']) assert.ok(fs.existsSync(path.join(out, `shard-${i}.${ext}`)), `shard-${i}.${ext}`);
  }
  assert.ok(fs.existsSync(path.join(out, 'plan.md')));
  const check = spawnSync(process.execPath, [path.join(__dirname, 'test-shards.js'), 'check', path.join(out, 'shard-1.tests'), list], { encoding: 'utf8' });
  assert.strictEqual(check.status, 1, 'the full list is not the list of shard 1');
  fs.rmSync(dir, { recursive: true, force: true });
});

// The duration report tests ride along: the build job runs only this file (`node --test scripts/ci/test-shards.test.js`).
require("./test-duration-report.test.js");
