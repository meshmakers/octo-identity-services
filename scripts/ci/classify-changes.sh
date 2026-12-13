#!/usr/bin/env bash
# classify-changes.sh -- decides whether the .NET tests of this run are needed (AB#10904, path filter).
#
# A change that only touches the npm dependency files of the Angular client (src/IdentityServices/ClientApp/package.json
# and package-lock.json, e.g. an npm Dependabot PR) cannot change what the .NET tests check. The Build step still runs
# (it restores the packages and builds the client with `npm run build`, which is what covers such a change), and so does
# the image build; only the .NET test jobs are skipped.
#
# Fail-safe: the tests are skipped only when ALL of these hold; any doubt runs them.
#   - the run is a pull request build, or a CI build on a branch whose last successful run is an ancestor of HEAD;
#   - the list of changed files is not empty and every file is on the npm-only list below;
#   - CiForceDotnetTests is not 'true'.
#
# Compared commits: a pull request build checks out the merge commit (HEAD^1 = target branch, HEAD^2 = PR head), so
# `HEAD^1..HEAD` is exactly the PR. A CI build compares with the sourceVersion of the last successful run of this
# definition on this branch (Azure DevOps REST, read with the build's own token; the token is never printed).
#
# Output: pipeline variables RunDotnetTests (this job) and runTests (job output, step name must be `classify`).
# Environment (set by the pipeline step): BUILD_REASON, SOURCE_BRANCH, COLLECTION_URI, PROJECT, DEFINITION_ID,
# SYSTEM_ACCESSTOKEN, FORCE (CiForceDotnetTests).
set -u

NPM_ONLY_REGEX='^src/IdentityServices/ClientApp/(package\.json|package-lock\.json)$'

decide() { # <true|false> <reason>
  echo "[change filter] .NET tests: $1 ($2)"
  echo "##vso[task.setvariable variable=RunDotnetTests]$1"
  echo "##vso[task.setvariable variable=runTests;isOutput=true]$1"
  exit 0
}

[ "${FORCE:-}" = "true" ] && decide true "CiForceDotnetTests=true"

BASE=""
case "${BUILD_REASON:-}" in
  PullRequest)
    git rev-parse --verify --quiet 'HEAD^2' >/dev/null 2>&1 || decide true "pull request build without a merge commit"
    BASE="$(git rev-parse 'HEAD^1')"
    ;;
  IndividualCI | BatchedCI)
    URL="${COLLECTION_URI:-}${PROJECT:-}/_apis/build/builds?definitions=${DEFINITION_ID:-}&branchName=${SOURCE_BRANCH:-}&statusFilter=completed&resultFilter=succeeded&queryOrder=finishTimeDescending&\$top=1&api-version=7.1"
    RESPONSE="$(curl -fsS --max-time 30 -H "Authorization: Bearer ${SYSTEM_ACCESSTOKEN:-}" "$URL" 2>/dev/null)" || decide true "last successful run could not be read"
    BASE="$(printf '%s' "$RESPONSE" | node -e 'let d="";process.stdin.on("data",c=>d+=c).on("end",()=>{try{const v=JSON.parse(d).value;process.stdout.write(v&&v[0]&&v[0].sourceVersion||"")}catch(e){}})')"
    [ -n "$BASE" ] || decide true "no earlier successful run on this branch"
    git cat-file -e "${BASE}^{commit}" 2>/dev/null || decide true "last successful commit ${BASE:0:8} is not in the checkout"
    git merge-base --is-ancestor "$BASE" HEAD 2>/dev/null || decide true "last successful commit ${BASE:0:8} is not an ancestor of HEAD"
    ;;
  *)
    decide true "build reason '${BUILD_REASON:-unknown}' always runs the tests"
    ;;
esac

CHANGED="$(git diff --name-only "$BASE" HEAD 2>/dev/null)" || decide true "git diff failed"
[ -n "$CHANGED" ] || decide true "no changed file between ${BASE:0:8} and HEAD (e.g. a rebuild for new upstream packages)"

echo "[change filter] changed files since ${BASE:0:8}:"
printf '%s\n' "$CHANGED" | head -n 30 | sed -e 's/^/  /' -e 's/##vso\[/##_vso[/g'

if printf '%s\n' "$CHANGED" | grep -qvE "$NPM_ONLY_REGEX"; then
  decide true "files outside the npm dependency files changed"
fi
decide false "only npm dependency files changed; Build and image build still run"
