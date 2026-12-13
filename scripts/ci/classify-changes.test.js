// Tests of classify-changes.sh (run in CI by the build job: `node --test scripts/ci/classify-changes.test.js`).
// Each case builds a throwaway git repository and runs the script in it. Needs git and bash, nothing else.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const script = path.join(__dirname, 'classify-changes.sh');
const NPM = 'src/IdentityServices/ClientApp/package.json';
const LOCK = 'src/IdentityServices/ClientApp/package-lock.json';

function git(cwd, ...args) {
  const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false', ...args], { cwd, encoding: 'utf8' });
  assert.strictEqual(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`);
  return r.stdout.trim();
}

function write(repo, file, text) {
  fs.mkdirSync(path.dirname(path.join(repo, file)), { recursive: true });
  fs.writeFileSync(path.join(repo, file), text);
}

// main: one commit. PR branch: one commit that changes `files`. The checkout is the merge commit, as in a PR build.
function prCheckout(files) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'classify-'));
  git(repo, 'init', '-q', '-b', 'main');
  write(repo, NPM, '{"a":1}\n');
  write(repo, LOCK, '{"a":1}\n');
  write(repo, 'src/Code.cs', 'class A {}\n');
  git(repo, 'add', '-A');
  git(repo, 'commit', '-q', '-m', 'base');
  git(repo, 'checkout', '-q', '-b', 'pr');
  for (const f of files) write(repo, f, `{"changed":"${f}"}\n`);
  git(repo, 'add', '-A');
  git(repo, 'commit', '-q', '-m', 'pr');
  git(repo, 'checkout', '-q', 'main');
  write(repo, 'main-only.txt', 'x\n'); // main moved on: HEAD^1 of the merge is this commit
  git(repo, 'add', '-A');
  git(repo, 'commit', '-q', '-m', 'main moves');
  git(repo, 'merge', '-q', '--no-ff', '-m', 'merge', 'pr');
  return repo;
}

function classify(repo, env) {
  const r = spawnSync('bash', [script], {
    cwd: repo,
    encoding: 'utf8',
    env: { PATH: process.env.PATH, HOME: os.tmpdir(), ...env },
  });
  assert.strictEqual(r.status, 0, r.stderr);
  const m = /##vso\[task\.setvariable variable=RunDotnetTests\](\w+)/.exec(r.stdout);
  assert.ok(m, `no decision in the output: ${r.stdout}`);
  assert.ok(r.stdout.includes('variable=runTests;isOutput=true]' + m[1]), 'job output runTests is set to the same value');
  return { run: m[1], out: r.stdout };
}

test('pull request that changes only the npm dependency files skips the .NET tests', () => {
  const repo = prCheckout([NPM, LOCK]);
  assert.strictEqual(classify(repo, { BUILD_REASON: 'PullRequest' }).run, 'false');
});

test('pull request that changes anything else runs the tests', () => {
  assert.strictEqual(classify(prCheckout([NPM, 'src/Code.cs']), { BUILD_REASON: 'PullRequest' }).run, 'true');
  assert.strictEqual(classify(prCheckout(['src/IdentityServices/ClientApp/package.json.bak']), { BUILD_REASON: 'PullRequest' }).run, 'true');
});

test('CiForceDotnetTests=true turns the filter off', () => {
  const repo = prCheckout([NPM]);
  assert.strictEqual(classify(repo, { BUILD_REASON: 'PullRequest', FORCE: 'true' }).run, 'true');
});

// AB#10966 case 3: the same npm-only change is a pull request that may skip and a main commit that must not skip.
test('every build reason except PullRequest runs the tests, also for an npm-only change (main CI)', () => {
  const repo = prCheckout([NPM, LOCK]);
  for (const reason of ['IndividualCI', 'BatchedCI', 'Manual', 'Schedule', 'ResourceTrigger', 'BuildCompletion', '']) {
    const { run, out } = classify(repo, { BUILD_REASON: reason, SOURCE_BRANCH: 'refs/heads/main' });
    assert.strictEqual(run, 'true', `reason '${reason}'`);
    assert.ok(out.includes('filter applies to pull request builds only'), out);
  }
});

test('a pull request build without a merge commit runs the tests', () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'classify-'));
  git(repo, 'init', '-q', '-b', 'main');
  write(repo, NPM, '{}\n');
  git(repo, 'add', '-A');
  git(repo, 'commit', '-q', '-m', 'one');
  write(repo, NPM, '{"b":2}\n');
  git(repo, 'commit', '-q', '-am', 'two');
  assert.strictEqual(classify(repo, { BUILD_REASON: 'PullRequest' }).run, 'true');
});
