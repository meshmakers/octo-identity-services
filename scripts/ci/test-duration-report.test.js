// Tests of test-duration-report.js (run in CI by the build job: `node --test scripts/ci/`).
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { parseDuration, parseTrx, buildReport, formatText, formatMarkdown, findTrx, parseArgs } = require('./test-duration-report.js');

const result = (name, duration, outcome = 'Passed') =>
  `    <UnitTestResult executionId="e" testId="t" testName="${name}" computerName="c" duration="${duration}" ` +
  `startTime="2026-12-13T13:36:07.0589820+01:00" outcome="${outcome}" testListId="l">\n      <Output><StdOut>log with <b>text</b></StdOut></Output>\n    </UnitTestResult>\n`;

const trx = (...results) =>
  `<?xml version="1.0" encoding="utf-8"?>\n<TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010">\n  <Results>\n${results.join('')}  </Results>\n</TestRun>\n`;

test('parseDuration reads the TRX formats', () => {
  assert.strictEqual(parseDuration('00:00:07.7810000'), 7.781);
  assert.strictEqual(parseDuration('00:01:58.0000000'), 118);
  assert.strictEqual(parseDuration('1.00:00:01'), 86401);
  assert.strictEqual(parseDuration('garbage'), null);
  assert.strictEqual(parseDuration(undefined), null);
});

test('parseTrx reads name, duration and outcome, decodes entities and skips the output of a test', () => {
  const tests = parseTrx(
    trx(result('Ns.A.Fast', '00:00:00.0040000'), result('Ns.B.Theory(kind: &quot;x&quot;, n: 1 &amp; 2)', '00:01:10.5000000', 'Failed'))
  );
  assert.deepStrictEqual(tests, [
    { name: 'Ns.A.Fast', seconds: 0.004, outcome: 'Passed' },
    { name: 'Ns.B.Theory(kind: "x", n: 1 & 2)', seconds: 70.5, outcome: 'Failed' },
  ]);
});

test('buildReport sorts by duration, cuts to the top N and counts the tests over the limit', () => {
  const tests = [
    { name: 'A', seconds: 5, outcome: 'Passed' },
    { name: 'B', seconds: 41, outcome: 'Passed' },
    { name: 'C', seconds: 31, outcome: 'Passed' },
    { name: 'D', seconds: 30, outcome: 'Passed' },
  ];
  const report = buildReport(tests, 2, 30);
  assert.deepStrictEqual(report.top.map((t) => t.name), ['B', 'C']);
  assert.deepStrictEqual(report.slow.map((t) => t.name), ['B', 'C'], 'exactly 30 s is not over the limit');
  assert.strictEqual(report.count, 4);
  assert.ok(Math.abs(report.totalMinutes - 107 / 60) < 1e-9);
});

test('a ##vso command in a test name is defused in the text and the Markdown report', () => {
  const report = buildReport([{ name: 'Ns.T(a: "##vso[task.complete result=Failed]")', seconds: 3, outcome: 'Passed' }], 5, 30);
  assert.ok(!formatText(report, 5, 30).includes('##vso['));
  assert.ok(!formatMarkdown(report, 'T', 30).includes('##vso['));
  assert.ok(formatMarkdown(report, 'T', 30).includes('##_vso['));
});

test('findTrx finds the TRX files of nested folders only', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'duration-report-'));
  try {
    fs.mkdirSync(path.join(dir, 'a', 'b'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'x.trx'), trx());
    fs.writeFileSync(path.join(dir, 'a', 'b', 'y.trx'), trx());
    fs.writeFileSync(path.join(dir, 'a', 'z.txt'), 'no');
    assert.deepStrictEqual(findTrx(dir).map((f) => path.relative(dir, f)), [path.join('a', 'b', 'y.trx'), 'x.trx']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('parseArgs rejects a missing directory and a bad number', () => {
  assert.throws(() => parseArgs([]));
  assert.throws(() => parseArgs(['d', '--top', 'x']));
  assert.deepStrictEqual(parseArgs(['d', '--top', '5', '--slow-seconds', '12']).top, 5);
});

test('the command prints the section, warns about slow tests, writes the summary and always exits 0', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'duration-report-'));
  try {
    fs.writeFileSync(
      path.join(dir, 'shard.trx'),
      trx(result('Ns.A.Fast', '00:00:01.0000000'), result('Ns.B.Slow', '00:00:45.0000000'), result('Ns.C.Mid', '00:00:20.0000000'))
    );
    const summary = path.join(dir, 'out', 'summary.md');
    const run = spawnSync(process.execPath, [path.join(__dirname, 'test-duration-report.js'), dir, '--top', '2', '--summary', summary], {
      encoding: 'utf8',
    });
    assert.strictEqual(run.status, 0);
    assert.match(run.stdout, /##\[group\]Slowest tests/);
    assert.match(run.stdout, /Slowest 2 of 3 tests/);
    assert.match(run.stdout, /1\.\s+45\.0 s\s+Ns\.B\.Slow/);
    assert.match(run.stdout, /##vso\[task\.logissue type=warning\]1 test\(s\) ran longer than 30 s/);
    assert.ok(!run.stdout.includes('Ns.A.Fast'), 'only the top 2 are listed');
    assert.match(fs.readFileSync(summary, 'utf8'), /\| 1 \| 45\.0 \| Ns\.B\.Slow \|/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('no TRX is a note, not a failure', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'duration-report-'));
  try {
    const run = spawnSync(process.execPath, [path.join(__dirname, 'test-duration-report.js'), dir], { encoding: 'utf8' });
    assert.strictEqual(run.status, 0);
    assert.match(run.stdout, /No test durations found/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
