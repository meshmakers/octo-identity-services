#!/usr/bin/env bash
# test-shards.sh -- plan and run the integration test shards of the identity CI.
#
#   plan <plan-dir> <shard-count>
#       Build job. Discovers the tests of the integration test assembly, writes the shard plan (test-shards.js) into
#       <plan-dir> and puts the plan table on the build summary page.
#   run <plan-dir> <shard-index> <results-dir> <warn-minutes>
#       Shard job. Checks that the shard's filter selects exactly the planned tests, runs them (and, in the shard that
#       carries them, the unit test projects), and writes a pipeline warning when the shard needed more than
#       <warn-minutes> minutes (the regression signal for the 20-minute CI target).
#
# Both run from the repository root, against the Release build output (buildConfiguration) the build job produced.
# No credentials are read or printed; the test host's environment is set by the pipeline step.
set -u

CONFIGURATION="${CI_TEST_CONFIGURATION:-Release}"
INTEGRATION_DLL="tests/IdentityServices.IntegrationTests/bin/${CONFIGURATION}/net10.0/IdentityServices.IntegrationTests.dll"
SHARD_CONFIG="tests/IdentityServices.IntegrationTests/test-shards.json"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

fail() {
  echo "##vso[task.logissue type=error]$*"
  exit 1
}

# Defuse log commands in text that came from a tool (test names, messages).
defuse() { sed -e 's/##vso\[/##_vso[/g' -e 's/##\[/#_#[/g'; }

discover() { # <filter or empty> <out-file>
  local filter="$1" out="$2"
  if [ -n "$filter" ]; then
    dotnet test "$INTEGRATION_DLL" --list-tests --filter "$filter" >"$out" 2>&1 || { tail -n 20 "$out" | defuse; return 1; }
  else
    dotnet test "$INTEGRATION_DLL" --list-tests >"$out" 2>&1 || { tail -n 20 "$out" | defuse; return 1; }
  fi
}

case "${1:-}" in
  plan)
    PLAN_DIR="${2:?plan dir}"
    COUNT="${3:?shard count}"
    [ -f "$INTEGRATION_DLL" ] || fail "[shards] $INTEGRATION_DLL does not exist: the Build step did not produce the integration test assembly."
    mkdir -p "$PLAN_DIR"
    discover "" "$PLAN_DIR/discovery-full.txt" || fail "[shards] test discovery failed."
    config_args=()
    [ -f "$SHARD_CONFIG" ] && config_args=(--config "$SHARD_CONFIG")
    node "$HERE/test-shards.js" plan "$PLAN_DIR/discovery-full.txt" "$COUNT" "$PLAN_DIR" ${config_args[@]+"${config_args[@]}"} || fail "[shards] the shard plan could not be written."
    echo "##vso[task.uploadsummary]$PLAN_DIR/plan.md"
    ;;

  run)
    PLAN_DIR="${2:?plan dir}"
    INDEX="${3:?shard index}"
    RESULTS="${4:?results dir}"
    WARN_MINUTES="${5:-12}"
    FILTER_FILE="$PLAN_DIR/shard-$INDEX.filter"
    [ -f "$FILTER_FILE" ] || fail "[shards] no plan for shard $INDEX in $PLAN_DIR."
    [ -f "$INTEGRATION_DLL" ] || fail "[shards] $INTEGRATION_DLL does not exist: the build output was not handed over."
    FILTER="$(cat "$FILTER_FILE")"
    mkdir -p "$RESULTS"

    # The test build output holds absolute paths of the build job's sources folder (static web assets manifest, the
    # [CallerFilePath] of the golden files). The agents of the pool use different work folders (/azp/_work/<n>/s), so make the
    # build job's path resolve to this checkout with a symlink. The folder can exist on this agent as a real directory: the
    # leftover workspace of an earlier job (an agent runs one job at a time; this job's own sources are $PWD). It is removed
    # only when it has the shape of an agent work folder (/azp/_work/<n>/s); anything else stops the shard.
    BUILD_ROOT="${CI_BUILD_SOURCES_DIR:-}"
    if [ -n "$BUILD_ROOT" ] && [ "$BUILD_ROOT" != "$PWD" ] && [ "${BUILD_ROOT#\$(}" = "$BUILD_ROOT" ]; then
      if [ -e "$BUILD_ROOT" ] && [ ! -L "$BUILD_ROOT" ]; then
        [[ "$BUILD_ROOT" =~ ^/azp/_work/[0-9]+/s$ ]] || fail "[shards] the build job's sources folder $BUILD_ROOT exists on this agent as a real directory that is not an agent work folder; the test build output refers to it."
        echo "Removing the leftover workspace $BUILD_ROOT of an earlier job on this agent"
        rm -rf -- "$BUILD_ROOT" || fail "[shards] cannot remove the leftover workspace $BUILD_ROOT."
      fi
      mkdir -p "$(dirname "$BUILD_ROOT")" && ln -sfn "$PWD" "$BUILD_ROOT" || fail "[shards] cannot link $BUILD_ROOT to $PWD."
      echo "Build job sources folder $BUILD_ROOT -> $PWD"
    fi

    # A pipeline artifact does not keep the Unix execute bit. xunit v3 starts the test assembly's own executable (the apphost
    # next to the dll, a file without extension) as a process: restore the bit, or discovery fails with "Permission denied".
    for dll in tests/*/bin/"${CONFIGURATION}"/net10.0/*.dll; do
      [ -f "${dll%.dll}" ] && chmod +x "${dll%.dll}"
    done

    # Coverage proof, shard side: the filter must select exactly the tests the plan gave this shard. The plan itself is a
    # partition of the discovered tests, so every test is in exactly one shard.
    discover "$FILTER" "$RESULTS/discovery-shard-$INDEX.txt" || fail "[shards] test discovery of shard $INDEX failed."
    node "$HERE/test-shards.js" check "$PLAN_DIR/shard-$INDEX.tests" "$RESULTS/discovery-shard-$INDEX.txt" | defuse
    if [ "${PIPESTATUS[0]}" -ne 0 ]; then
      echo "Output of the discovery run (last 25 lines):"
      tail -n 25 "$RESULTS/discovery-shard-$INDEX.txt" | defuse
      fail "[shards] shard $INDEX: the filter does not select the planned tests (see the lines above); a test would run twice or not at all."
    fi

    START=$(date +%s)
    RC=0
    BLAME=(--blame-hang --blame-hang-timeout 8m --blame-hang-dump-type none)

    echo "=== Shard $INDEX: integration tests"
    dotnet test "$INTEGRATION_DLL" --filter "$FILTER" "${BLAME[@]}" \
      --logger "trx;LogFileName=integration-shard-$INDEX.trx" --results-directory "$RESULTS" || RC=1

    if [ "$(cat "$PLAN_DIR/shard-$INDEX.units")" = "true" ]; then
      for dll in tests/*UnitTests/bin/"${CONFIGURATION}"/net10.0/*UnitTests.dll; do
        [ -f "$dll" ] || continue
        echo "=== Shard $INDEX: unit tests $(basename "$dll")"
        dotnet test "$dll" "${BLAME[@]}" \
          --logger "trx;LogFileName=$(basename "$dll" .dll).trx" --results-directory "$RESULTS" || RC=1
      done
    fi

    ELAPSED=$(( $(date +%s) - START ))
    echo "Shard $INDEX ran $((ELAPSED / 60)) min $((ELAPSED % 60)) s (warning threshold: $WARN_MINUTES min)."
    if [ "$ELAPSED" -gt $(( WARN_MINUTES * 60 )) ]; then
      echo "##vso[task.logissue type=warning]Integration test shard $INDEX ran $((ELAPSED / 60)) min, over the $WARN_MINUTES min warning threshold (IntegrationTestShardWarnMinutes): the CI target is 20 min per run. Rebalance the shards (tests/IdentityServices.IntegrationTests/test-shards.json) or add a shard (testShards parameter AND the condition of the publish job in azure-pipelines.yml, which names every shard: a testShards value other than 1, 2, 3 fails the run red until both match)."
    fi
    exit "$RC"
    ;;

  unlink)
    # After the job: remove the symlink that `run` made at the build job's sources path, so that no directory is left on
    # the agent for the next job to trip over. Only a symlink of the shape of an agent work folder is removed.
    BUILD_ROOT="${CI_BUILD_SOURCES_DIR:-}"
    if [ -n "$BUILD_ROOT" ] && [ -L "$BUILD_ROOT" ] && [[ "$BUILD_ROOT" =~ ^/azp/_work/[0-9]+/s$ ]]; then
      rm -f -- "$BUILD_ROOT" && echo "Removed the link $BUILD_ROOT"
    fi
    ;;

  *)
    echo "usage: test-shards.sh plan <plan-dir> <shard-count> | run <plan-dir> <shard-index> <results-dir> <warn-minutes> | unlink" >&2
    exit 2
    ;;
esac
