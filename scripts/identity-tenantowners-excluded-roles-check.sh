#!/usr/bin/env bash
# identity-tenantowners-excluded-roles-check.sh -- READ-ONLY list of TenantOwners groups that carry AiBudgetAdmin or
# ClientProvisioning.
#
# The group TenantOwners never carries AiBudgetAdmin or ClientProvisioning (System.Identity.Bootstrap seed). The old
# infrastructure migration 9→10 gave the group every role of the tenant; on a cluster with several identity replicas it
# could run after the Bootstrap apply of another replica and add both roles. From the identity release with this script on,
# every child tenant setup takes these two edges off TenantOwners again (the system tenant is only reported). Run this
# before a release to the next stage to see which tenants are affected and how many members each group has (they lose the
# inherited roles in that tenant).
#
# Data source: the cluster's MongoDB, read directly with mongosh inside the MongoDB pod (scripts/lib/identity-mongo.sh),
# readPreference=secondaryPreferred. No octo-cli, no token. Every query carries maxTimeMS (--max-time-ms).
#
# It writes nothing: the JavaScript (identity-tenantowners-excluded-roles-check.js) uses read operations only, and a
# guard refuses to run it when it contains a write-capable call (--self-check runs the guard alone). The password
# handling is the one of identity-association-duplicate-check.sh (stdin only, never argv or output).
#
# Access: kubectl access to the namespace of the MongoDB pods (get secret, list pods, exec) -- on shared clusters via
# breakglass or Semaphore (agent-operating-rules), never through extra RBAC rights.
# Exit codes: 0 = no TenantOwners group carries an excluded role, 2 = findings, 1 = error / incomplete.

set -euo pipefail

SCRIPT_NAME="$(basename "$0")"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CHECK_JS="$SCRIPT_DIR/identity-tenantowners-excluded-roles-check.js"

# shellcheck source=lib/identity-mongo.sh
. "$SCRIPT_DIR/lib/identity-mongo.sh"

usage() {
    cat <<EOF
Usage: $SCRIPT_NAME --context <kube-context> [options] [tenant ...]
       $SCRIPT_NAME --self-check

Read-only list of TenantOwners groups that carry AiBudgetAdmin or ClientProvisioning, straight from MongoDB.

  tenant ...              Tenants to check (space or comma separated). Default: the system tenant + every tenant in
                          <system-db>.RtEntity_SystemTenant.
  --max-time-ms <n>       maxTimeMS of every MongoDB query (default: 60000).
$(mongo_options_help)
  --self-check            Only run the guard over the JavaScript and exit (0 = clean, 1 = refused).
  -h, --help              This help.

Output: TSV on stdout, one row per edge TenantOwners -> excluded role:
  tenant  group  role  edge  members
One summary line per tenant on stderr.
EOF
}

check_guard() {
    local refused=0
    mongo_deny_guard "$CHECK_JS" || refused=1
    if grep -n -E '\.[[:space:]]*(delete|aggregate)[A-Za-z]*' "$CHECK_JS" >&2; then
        echo "refusing: $(basename "$CHECK_JS") contains a delete or aggregate member" >&2; refused=1
    fi
    mongo_handle_guard "$CHECK_JS" 'getCollection("RtEntity_SystemTenant")' 'getCollection("RtEntity_SystemIdentityRole")' \
        'getCollection("RtEntity_SystemIdentityGroup")' 'getCollection("RtAssociation")' \
        'getSiblingDB(PARAMS.systemDb)' 'getSiblingDB(t.db)' || refused=1
    return "$refused"
}

MAX_TIME_MS=60000
SELF_CHECK=false
READ_PREF="secondaryPreferred&maxStalenessSeconds=90"
TENANTS=()
while [ $# -gt 0 ]; do
    mongo_take_opt "$@"
    if [ "$MONGO_TAKEN" -gt 0 ]; then shift "$MONGO_TAKEN"; continue; fi
    case "$1" in
        --max-time-ms) [ $# -ge 2 ] || mongo_die "--max-time-ms needs a value"; MAX_TIME_MS="$2"; shift 2 ;;
        --self-check) SELF_CHECK=true; shift ;;
        -h|--help) usage; exit 0 ;;
        -*) mongo_die "unknown option $1" ;;
        *) IFS=',' read -r -a _parts <<<"$1"; for p in "${_parts[@]}"; do [ -n "$p" ] && TENANTS+=("$p"); done; shift ;;
    esac
done

if [ "$SELF_CHECK" = true ]; then
    check_guard || mongo_die "guard refused the JavaScript"
    echo "guard: clean" >&2
    exit 0
fi

[ -n "$MONGO_CONTEXT" ] || { usage >&2; mongo_die "--context is required"; }
mongo_validate
[[ "$MAX_TIME_MS" =~ ^[1-9][0-9]{0,6}$ ]] || mongo_die "invalid --max-time-ms (1..9999999)"
TENANTS_JSON=""
for t in ${TENANTS[@]+"${TENANTS[@]}"}; do
    [[ "$t" =~ $MONGO_NAME_RE ]] || mongo_die "invalid tenant id: $t"
    TENANTS_JSON="${TENANTS_JSON:+$TENANTS_JSON,}\"$t\""
done
PARAMS_JS="const PARAMS = {\"systemDb\":\"$MONGO_SYSTEM_DB\",\"tenants\":[$TENANTS_JSON],\"maxTimeMs\":$MAX_TIME_MS};"
check_guard || mongo_die "guard refused the JavaScript -- not running anything"

mongo_setup tenantowners-excluded-check
echo "Reading MongoDB in $MONGO_CONTEXT ($MONGO_NAMESPACE/$MONGO_POD), system DB $MONGO_SYSTEM_DB, read-only ..." >&2
OUT="$MONGO_WORK/check.out"
if ! mongo_run_js "readPreference=$READ_PREF" "$PARAMS_JS" "$CHECK_JS" "$OUT"; then
    mongo_show_error
    MONGO_PW=""
    mongo_die "check failed"
fi
MONGO_PW=""
grep -q '^END$' "$OUT" || mongo_die "check output incomplete (no END marker)"

printf 'tenant\tgroup\trole\tedge\tmembers\n'
sed -n 's/^FOUND	//p' "$OUT"
{
    echo
    echo "# per tenant: TenantOwners groups, edges to AiBudgetAdmin/ClientProvisioning"
    sed -n 's/^SUM	//p' "$OUT" | awk -F'\t' '{ printf "# %-28s groups %s, excluded-role edges %s\n", $1, $2, $3 }'
    sed -n 's/^NODB	//p' "$OUT" | awk -F'\t' '{ printf "# %-28s NO DATABASE (%s)\n", $1, $2 }'
} >&2

INCOMPLETE="$(grep -c -E '^NODB	' "$OUT" || true)"
NFOUND="$(grep -c '^FOUND	' "$OUT" || true)"
if [ "$INCOMPLETE" -gt 0 ]; then echo "Result: $NFOUND edge(s), $INCOMPLETE tenant(s) without database (exit 1)" >&2; exit 1; fi
if [ "$NFOUND" -gt 0 ]; then echo "Result: $NFOUND edge(s) TenantOwners -> excluded role (exit 2)" >&2; exit 2; fi
echo "Result: no TenantOwners group carries AiBudgetAdmin or ClientProvisioning (exit 0)" >&2
exit 0
