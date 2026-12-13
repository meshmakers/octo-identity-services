#!/usr/bin/env node
// test-shards.js -- shard plan of the identity integration tests (AB#10904).
//
// The integration tests run in parallel CI jobs (shards), each with its own MongoDB container. This script decides
// which test class runs in which shard. The assignment is computed from the tests the build discovers, so nothing is
// maintained by hand: a new test class is placed automatically, and every test is in exactly one shard.
//
//   plan <discovery-list> <shard-count> <out-dir> [--config <json>]
//       <discovery-list> is the output of `dotnet test <dll> --list-tests` (VSTest). Writes into <out-dir>:
//         shard-<i>.filter   VSTest filter of shard i (FullyQualifiedName~<class>. alternatives)
//         shard-<i>.tests    the tests the filter must select, one display name per line (sorted)
//         shard-<i>.units    "true" in the shard that also runs the unit test projects, else "false"
//         plan.json, plan.md the assignment and a summary (plan.md goes onto the build summary page)
//       Classes are assigned heaviest first to the lightest shard (longest-processing-time rule); the weight of a class
//       is its number of tests plus a per-class cost (one test host per class), both overridable per class in the
//       config file (tests/IdentityServices.IntegrationTests/test-shards.json). Ties break by class name, so the plan is
//       the same for the same discovery list.
//   check <expected-tests-file> <discovery-list>
//       Exits 1 when the tests a shard's filter selects are not exactly the tests the plan gave it. Run by every shard
//       before it runs its tests; together with the plan (a partition of the discovered tests) this proves that every
//       test is in exactly one shard.
//
// No dependencies besides node; no secrets are read or written.
'use strict';

const fs = require('fs');
const path = require('path');

const DEFAULT_CLASS_COST = 3; // tests-equivalents per class: host start of a class fixture
const DEFAULT_UNIT_WEIGHT = 150; // tests-equivalents of the three unit test projects

/** Test names of a `dotnet test --list-tests` output: the lines indented by four blanks. */
function parseDiscovery(text) {
  return text
    .split(/\r?\n/)
    .filter((line) => /^ {4}\S/.test(line))
    .map((line) => line.trim());
}

/** Fully qualified class name of a display name `Ns.Class.Method(arg: value)`. */
function classOf(testName) {
  const noArgs = testName.replace(/\(.*$/s, '');
  const dot = noArgs.lastIndexOf('.');
  if (dot <= 0) {
    throw new Error(`Cannot read the class of test name '${testName}'`);
  }
  return noArgs.substring(0, dot);
}

/** Plan: classes -> shards. Pure function over the list of test names. */
function buildPlan(testNames, shardCount, config = {}) {
  if (!Number.isInteger(shardCount) || shardCount < 1) {
    throw new Error(`shard count must be a positive integer, got ${shardCount}`);
  }
  if (testNames.length === 0) {
    throw new Error('the discovery list holds no test; refusing to plan an empty suite');
  }
  const classCost = config.classCost ?? DEFAULT_CLASS_COST;
  const unitWeight = config.unitTestsWeight ?? DEFAULT_UNIT_WEIGHT;
  const overrides = config.classWeights ?? {};

  const byClass = new Map();
  for (const name of testNames) {
    const cls = classOf(name);
    if (!byClass.has(cls)) byClass.set(cls, []);
    byClass.get(cls).push(name);
  }

  const items = [...byClass.entries()].map(([cls, tests]) => ({
    cls,
    tests,
    weight: overrides[cls] ?? tests.length + classCost,
  }));
  items.sort((a, b) => b.weight - a.weight || (a.cls < b.cls ? -1 : a.cls > b.cls ? 1 : 0));

  const shards = Array.from({ length: shardCount }, (_, i) => ({ index: i + 1, weight: 0, classes: [], tests: [], units: false }));
  const lightest = () => shards.reduce((m, s) => (s.weight < m.weight || (s.weight === m.weight && s.index < m.index) ? s : m));

  // The unit test projects are one more item, placed before the classes so that they land on the first shard when the
  // weights are equal and are counted when the classes are balanced around them.
  const unitShard = shards[0];
  unitShard.units = true;
  unitShard.weight += unitWeight;
  for (const item of items) {
    const shard = lightest();
    shard.classes.push(item.cls);
    shard.tests.push(...item.tests);
    shard.weight += item.weight;
  }
  for (const shard of shards) {
    shard.classes.sort();
    shard.tests.sort();
  }
  return { shardCount, totalTests: testNames.length, totalClasses: items.length, shards };
}

/** VSTest filter of a shard. `Ns.Class.` (trailing dot) so that a class name that is the prefix of another one cannot match it. */
function filterOf(classes) {
  if (classes.length === 0) {
    // A shard without a class would run every test: select nothing instead.
    return 'FullyQualifiedName=__no_test_in_this_shard__';
  }
  return classes.map((c) => `FullyQualifiedName~${c}.`).join('|');
}

function writePlan(plan, outDir) {
  fs.mkdirSync(outDir, { recursive: true });
  for (const shard of plan.shards) {
    fs.writeFileSync(path.join(outDir, `shard-${shard.index}.filter`), filterOf(shard.classes) + '\n');
    fs.writeFileSync(path.join(outDir, `shard-${shard.index}.tests`), shard.tests.join('\n') + (shard.tests.length ? '\n' : ''));
    fs.writeFileSync(path.join(outDir, `shard-${shard.index}.units`), shard.units ? 'true\n' : 'false\n');
  }
  fs.writeFileSync(path.join(outDir, 'plan.json'), JSON.stringify(plan, null, 2) + '\n');
  const lines = ['### Integration test shards (AB#10904)', '', `${plan.totalTests} tests in ${plan.totalClasses} classes, ${plan.shardCount} shards.`, ''];
  lines.push('| Shard | Tests | Classes | Weight | Unit tests |', '|---|---|---|---|---|');
  for (const s of plan.shards) {
    lines.push(`| ${s.index} | ${s.tests.length} | ${s.classes.length} | ${s.weight} | ${s.units ? 'yes' : 'no'} |`);
  }
  fs.writeFileSync(path.join(outDir, 'plan.md'), lines.join('\n') + '\n');
}

/** Difference between the planned and the discovered tests of a shard (multisets). */
function compareTests(expected, discovered) {
  const count = (list) => list.reduce((m, n) => m.set(n, (m.get(n) ?? 0) + 1), new Map());
  const e = count(expected);
  const d = count(discovered);
  const missing = [];
  const unexpected = [];
  for (const [name, n] of e) if ((d.get(name) ?? 0) < n) missing.push(name);
  for (const [name, n] of d) if ((e.get(name) ?? 0) < n) unexpected.push(name);
  return { missing, unexpected };
}

function readConfig(file) {
  if (!file) return {};
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function main(argv) {
  const [cmd, ...args] = argv;
  if (cmd === 'plan') {
    const cfgIndex = args.indexOf('--config');
    const config = cfgIndex >= 0 ? readConfig(args[cfgIndex + 1]) : {};
    const positional = cfgIndex >= 0 ? args.filter((_, i) => i !== cfgIndex && i !== cfgIndex + 1) : args;
    const [listFile, count, outDir] = positional;
    const plan = buildPlan(parseDiscovery(fs.readFileSync(listFile, 'utf8')), Number(count), config);
    writePlan(plan, outDir);
    console.log(fs.readFileSync(path.join(outDir, 'plan.md'), 'utf8'));
    return 0;
  }
  if (cmd === 'check') {
    const [expectedFile, listFile] = args;
    const expected = fs.readFileSync(expectedFile, 'utf8').split(/\r?\n/).filter(Boolean);
    const discovered = parseDiscovery(fs.readFileSync(listFile, 'utf8'));
    const { missing, unexpected } = compareTests(expected, discovered);
    if (missing.length === 0 && unexpected.length === 0 && expected.length > 0) {
      console.log(`[shard check] the filter selects exactly the ${expected.length} planned tests.`);
      return 0;
    }
    const show = (label, list) => list.slice(0, 10).forEach((n) => console.log(`  ${label}: ${n}`));
    console.log(`[shard check] FAILED: planned ${expected.length}, filter selects ${discovered.length}; ${missing.length} planned test(s) not selected, ${unexpected.length} selected that are not planned.`);
    show('not selected', missing);
    show('not planned', unexpected);
    return 1;
  }
  console.error('usage: test-shards.js plan <list> <shards> <out-dir> [--config <json>] | check <expected-tests> <list>');
  return 2;
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}

module.exports = { parseDiscovery, classOf, buildPlan, filterOf, compareTests };
