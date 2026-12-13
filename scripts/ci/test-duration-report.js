#!/usr/bin/env node
// test-duration-report.js -- the slowest tests of a CI job, read from its TRX files.
//
//   node scripts/ci/test-duration-report.js <results-dir> [--top 20] [--slow-seconds 30] [--summary <file.md>]
//
// Reads every *.trx under <results-dir> (recursively) and prints the <top> slowest tests with their duration, how many
// tests ran longer than <slow-seconds>, and the summed test time. With --summary it also writes the same table as
// Markdown, for the build summary page. It never fails the job: a missing or unreadable TRX only prints a note, because
// the report is a diagnostic and must not hide the test result.
//
// Output is data from test names: ##vso log commands in a name are defused before they reach the log.
'use strict';

const fs = require('fs');
const path = require('path');

const DEFAULT_TOP = 20;
const DEFAULT_SLOW_SECONDS = 30;

function decodeXml(text) {
  return text
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n)))
    .replace(/&amp;/g, '&');
}

// "00:00:07.7810000" or "1.02:03:04.5" -> seconds.
function parseDuration(text) {
  const m = /^(?:(\d+)\.)?(\d+):(\d+):(\d+(?:\.\d+)?)$/.exec(text || '');
  if (!m) return null;
  return Number(m[1] || 0) * 86400 + Number(m[2]) * 3600 + Number(m[3]) * 60 + Number(m[4]);
}

function attributesOf(tag) {
  const attrs = {};
  const re = /([\w:.-]+)="([^"]*)"/g;
  let m;
  while ((m = re.exec(tag)) !== null) attrs[m[1]] = decodeXml(m[2]);
  return attrs;
}

// The tests of one TRX text: [{ name, seconds, outcome }]. Only the opening tag of each result is read (the output of a
// test, which can be large, is skipped).
function parseTrx(text) {
  const tests = [];
  const re = /<UnitTestResult\s([^>]*?)\/?>/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    const a = attributesOf(m[1]);
    const seconds = parseDuration(a.duration);
    if (a.testName === undefined || seconds === null) continue;
    tests.push({ name: a.testName, seconds, outcome: a.outcome || '' });
  }
  return tests;
}

function findTrx(dir) {
  const found = [];
  const walk = (d) => {
    let entries;
    try {
      entries = fs.readdirSync(d, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.isFile() && e.name.endsWith('.trx')) found.push(p);
    }
  };
  walk(dir);
  return found.sort();
}

const defuse = (s) => s.replace(/##vso\[/g, '##_vso[').replace(/##\[/g, '#_#[');

function buildReport(tests, top, slowSeconds) {
  const sorted = [...tests].sort((a, b) => b.seconds - a.seconds || a.name.localeCompare(b.name));
  const total = tests.reduce((sum, t) => sum + t.seconds, 0);
  return {
    count: tests.length,
    totalMinutes: total / 60,
    slow: sorted.filter((t) => t.seconds > slowSeconds),
    top: sorted.slice(0, top),
  };
}

function formatText(report, top, slowSeconds) {
  const lines = [
    `Slowest ${report.top.length} of ${report.count} tests (summed test time ${report.totalMinutes.toFixed(1)} min; ` +
      `${report.slow.length} test(s) over ${slowSeconds} s):`,
  ];
  report.top.forEach((t, i) => lines.push(`${String(i + 1).padStart(3)}. ${t.seconds.toFixed(1).padStart(7)} s  ${t.name}`));
  return defuse(lines.join('\n'));
}

function formatMarkdown(report, title, slowSeconds) {
  const cell = (s) => defuse(s).replace(/\|/g, '\\|');
  const lines = [
    `### ${title}`,
    '',
    `${report.count} tests, summed test time ${report.totalMinutes.toFixed(1)} min, ${report.slow.length} over ${slowSeconds} s.`,
    '',
    '| # | Seconds | Test |',
    '|---|---:|---|',
  ];
  report.top.forEach((t, i) => lines.push(`| ${i + 1} | ${t.seconds.toFixed(1)} | ${cell(t.name)} |`));
  return lines.join('\n') + '\n';
}

function parseArgs(argv) {
  const opts = { dir: null, top: DEFAULT_TOP, slowSeconds: DEFAULT_SLOW_SECONDS, summary: null, title: 'Slowest tests' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--top') opts.top = Number(argv[++i]);
    else if (a === '--slow-seconds') opts.slowSeconds = Number(argv[++i]);
    else if (a === '--summary') opts.summary = argv[++i];
    else if (a === '--title') opts.title = argv[++i];
    else if (!opts.dir) opts.dir = a;
    else throw new Error(`unexpected argument ${a}`);
  }
  if (!opts.dir) throw new Error('usage: test-duration-report.js <results-dir> [--top N] [--slow-seconds N] [--summary file.md] [--title text]');
  if (!Number.isFinite(opts.top) || opts.top < 1) throw new Error('--top must be a positive number');
  if (!Number.isFinite(opts.slowSeconds) || opts.slowSeconds <= 0) throw new Error('--slow-seconds must be a positive number');
  return opts;
}

function main(argv) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (e) {
    console.error(e.message);
    return 2;
  }

  const files = findTrx(opts.dir);
  const tests = [];
  for (const f of files) {
    try {
      tests.push(...parseTrx(fs.readFileSync(f, 'utf8')));
    } catch (e) {
      console.log(`Note: ${path.basename(f)} could not be read for the duration report: ${e.message}`);
    }
  }
  if (tests.length === 0) {
    console.log(`No test durations found: no *.trx with results under ${opts.dir}.`);
    return 0;
  }

  const report = buildReport(tests, opts.top, opts.slowSeconds);
  console.log('##[group]Slowest tests');
  console.log(formatText(report, opts.top, opts.slowSeconds));
  console.log('##[endgroup]');
  if (report.slow.length > 0) {
    console.log(
      `##vso[task.logissue type=warning]${report.slow.length} test(s) ran longer than ${opts.slowSeconds} s; the slowest is ` +
        `${defuse(report.slow[0].name)} (${report.slow[0].seconds.toFixed(1)} s). The list is in the 'Slowest tests' log section.`
    );
  }
  if (opts.summary) {
    try {
      fs.mkdirSync(path.dirname(opts.summary), { recursive: true });
      fs.writeFileSync(opts.summary, formatMarkdown(report, opts.title, opts.slowSeconds));
      console.log(`##vso[task.uploadsummary]${opts.summary}`);
    } catch (e) {
      console.log(`Note: the summary file ${opts.summary} could not be written: ${e.message}`);
    }
  }
  return 0;
}

if (require.main === module) process.exit(main(process.argv.slice(2)));

module.exports = { parseDuration, parseTrx, buildReport, formatText, formatMarkdown, findTrx, parseArgs };
