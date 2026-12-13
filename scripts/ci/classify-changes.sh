#!/usr/bin/env bash
# classify-changes.sh -- decides whether the .NET tests of this run are needed (path filter, pull request builds only).
#
# A pull request that only touches the npm dependency files of the Angular client (src/IdentityServices/ClientApp/package.json
# and package-lock.json, e.g. an npm Dependabot PR) cannot change what the .NET tests check. The Build step still runs
# (it restores the packages and builds the client with `npm run build`, which is what covers such a change), and so does
# the image build; only the .NET test jobs are skipped.
#
# The filter applies to PULL REQUEST builds only (AB#10966). Every other build reason (CI on main, dev/* and test/*,
# manual, scheduled, resource trigger of the upstream chain) runs the tests: the restore takes upstream packages from a
# floating 0.1.* range, so a commit that changes no file of this repository can still bring untested upstream packages,
# and a main build pushes the image. A git diff cannot see that, so on main every commit runs the tests.
#
# Fail-safe: the tests are skipped only when ALL of these hold; any doubt runs them.
#   - the build reason is PullRequest and the checkout is the merge commit (HEAD^1 = target branch, HEAD^2 = PR head),
#     so `HEAD^1..HEAD` is exactly the PR;
#   - the list of changed files is not empty and every file is on the npm-only list below;
#   - CiForceDotnetTests is not 'true'.
#
# Output: pipeline variables RunDotnetTests (this job) and runTests (job output, step name must be `classify`).
# Environment (set by the pipeline step): BUILD_REASON, FORCE (CiForceDotnetTests).
# Script test: scripts/ci/classify-changes.test.js.
set -u

NPM_ONLY_REGEX='^src/IdentityServices/ClientApp/(package\.json|package-lock\.json)$'

decide() { # <true|false> <reason>
  echo "[change filter] .NET tests: $1 ($2)"
  echo "##vso[task.setvariable variable=RunDotnetTests]$1"
  echo "##vso[task.setvariable variable=runTests;isOutput=true]$1"
  exit 0
}

[ "${FORCE:-}" = "true" ] && decide true "CiForceDotnetTests=true"

[ "${BUILD_REASON:-}" = "PullRequest" ] || decide true "build reason '${BUILD_REASON:-unknown}' always runs the tests (the filter applies to pull request builds only)"
git rev-parse --verify --quiet 'HEAD^2' >/dev/null 2>&1 || decide true "pull request build without a merge commit"
BASE="$(git rev-parse 'HEAD^1')"

CHANGED="$(git diff --name-only "$BASE" HEAD 2>/dev/null)" || decide true "git diff failed"
[ -n "$CHANGED" ] || decide true "no changed file between ${BASE:0:8} and HEAD"

echo "[change filter] changed files since ${BASE:0:8}:"
printf '%s\n' "$CHANGED" | head -n 30 | sed -e 's/^/  /' -e 's/##vso\[/##_vso[/g'

if printf '%s\n' "$CHANGED" | grep -qvE "$NPM_ONLY_REGEX"; then
  decide true "files outside the npm dependency files changed"
fi
decide false "only npm dependency files changed; Build and image build still run"
