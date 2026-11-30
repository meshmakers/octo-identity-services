#!/usr/bin/env bash
# identity-association-duplicate-check.sh -- READ-ONLY count of duplicate associations in every tenant database.
#
# Concurrent tenant seed imports could write an association twice; a revoke then deletes one copy and the other
# keeps the grant. This script groups ALL documents of RtAssociation per tenant database by (originRtId,
# associationRoleId, targetRtId) -- not only the seed associations -- and reports every group with more than one
# document: tenant, role, origin, target, count, the _ids (oldest first), the creation time of each _id (from the
# ObjectId) and whether the copies are identical in the mapped association fields. Its output is the input of
# identity-association-duplicate-cleanup.sh.
#
# Data source: the cluster's MongoDB, read directly with mongosh inside the MongoDB pod (scripts/lib/identity-mongo.sh),
# readPreference=secondaryPreferred (--read-primary: primary, for the check right after a cleanup). No octo-cli, no token. Bounded: every query and the aggregation carry maxTimeMS (--max-time-ms),
# the aggregation runs with allowDiskUse false and reports at most --max-groups groups per tenant.
#
# It writes nothing: the JavaScript (identity-association-duplicate-check.js) uses read operations only, and a guard
# refuses to run it when it contains a write-capable call, an output stage or an aggregation operator outside a short
# allow list (--self-check runs the guard alone; scripts/tests/identity-association-duplicate.test.sh proves that it
# trips). It warns when the MongoDB user has write privileges (connectionStatus; reported, not enforced: on clusters
# only the admin secret exists). The password handling is the one of identity-bootstrap-seed-check.sh (stdin only, never argv or output).
#
# Access: kubectl access to the namespace of the MongoDB pods (get secret, list pods, exec) -- on shared clusters via
# breakglass or Semaphore (agent-operating-rules), never through extra RBAC rights.
# Exit codes: 0 = no duplicate, 2 = duplicates found, 1 = error / incomplete (a tenant unreadable, truncated, no DB).

set -euo pipefail

SCRIPT_NAME="$(basename "$0")"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CHECK_JS="$SCRIPT_DIR/identity-association-duplicate-check.js"
# shellcheck source=lib/identity-mongo.sh
. "$SCRIPT_DIR/lib/identity-mongo.sh"

usage() {
    cat <<EOF
Usage: $SCRIPT_NAME --context <kube-context> [options] [tenant ...]
       $SCRIPT_NAME --self-check

Read-only count of duplicate associations (same origin, role and target) per tenant, straight from MongoDB.

  tenant ...              Tenants to check (space or comma separated). Default: the system tenant + every tenant in
                          <system-db>.RtEntity_SystemTenant.
  --max-time-ms <n>       maxTimeMS of every MongoDB operation (default: 60000).
  --max-groups <n>        Duplicate groups reported per tenant at most (default: 10000); more = LIMIT, exit 1.
  --read-primary          Read the primary instead of a secondary (use it for the check right after a cleanup: a
                          secondary may lag up to 90 s and still show, or hide, a copy).
$(mongo_options_help)
  --self-check            Only run the guard over the JavaScript and exit (0 = clean, 1 = refused).
  -h, --help              This help.

Output: TSV on stdout, one row per duplicate group:
  tenant  role  origin  target  count  ids  created  identical
ids and created are comma separated, oldest first; identical is "yes" or "no:<fields that differ>". Save stdout to a
file and pass it to identity-association-duplicate-cleanup.sh. One summary line per tenant on stderr.
EOF
}

# Aggregation operators and field paths the JavaScript may use. Everything else that starts with $ is refused, so no
# output stage ($out, $merge), no server-side code ($function, $where, $accumulator) and no other stage can slip in.
ALLOWED_DOLLAR_TOKENS=' $group $match $sort $limit $sum $gt $originRtId $associationRoleId $targetRtId '

check_guard() {
    local refused=0 tok
    mongo_deny_guard "$CHECK_JS" || refused=1
    # Read-only: no delete either (the shared deny list leaves deleteOne to the cleanup's own guard).
    if grep -n -E '\.[[:space:]]*delete[A-Za-z]*' "$CHECK_JS" >&2; then
        echo "refusing: $(basename "$CHECK_JS") contains a delete member" >&2; refused=1
    fi
    mongo_handle_guard "$CHECK_JS" 'getCollection("RtEntity_SystemTenant")' 'getCollection("RtAssociation")' \
        'getSiblingDB(PARAMS.systemDb)' 'getSiblingDB(t.db)' || refused=1
    for tok in $(grep -o -E '\$[A-Za-z_][A-Za-z0-9_]*' "$CHECK_JS" | sort -u); do
        case "$ALLOWED_DOLLAR_TOKENS" in
            *" $tok "*) ;;
            *) echo "refusing: $(basename "$CHECK_JS") uses $tok, which is not in the aggregation allow list" >&2; refused=1 ;;
        esac
    done
    # The aggregation must stay bounded: every occurrence of allowDiskUse (comments too) is exactly
    # "allowDiskUse: false" followed by "," or "}", and every line with an aggregate call carries it and maxTimeMS.
    if [ "$(grep -o -E 'allowDiskUse' "$CHECK_JS" | wc -l)" -ne "$(grep -o -E 'allowDiskUse: false[[:space:]]*[,}]' "$CHECK_JS" | wc -l)" ]; then
        grep -n -E 'allowDiskUse' "$CHECK_JS" >&2
        echo "refusing: $(basename "$CHECK_JS") sets allowDiskUse to something other than false" >&2; refused=1
    fi
    if grep -E '\.aggregate[[:space:]]*\(' "$CHECK_JS" | grep -v -E 'allowDiskUse: false[[:space:]]*[,}]' | grep -q .; then
        echo "refusing: aggregation without allowDiskUse: false on the same line" >&2; refused=1
    fi
    if grep -E '\.aggregate[[:space:]]*\(' "$CHECK_JS" | grep -v -F 'maxTimeMS: PARAMS.maxTimeMs' | grep -q .; then
        echo "refusing: aggregation without maxTimeMS on the same line" >&2; refused=1
    fi
    return "$refused"
}

MAX_TIME_MS=60000
MAX_GROUPS=10000
SELF_CHECK=false
READ_PREF="secondaryPreferred&maxStalenessSeconds=90"
TENANTS=()
while [ $# -gt 0 ]; do
    mongo_take_opt "$@"
    if [ "$MONGO_TAKEN" -gt 0 ]; then shift "$MONGO_TAKEN"; continue; fi
    case "$1" in
        --max-time-ms) [ $# -ge 2 ] || mongo_die "--max-time-ms needs a value"; MAX_TIME_MS="$2"; shift 2 ;;
        --max-groups) [ $# -ge 2 ] || mongo_die "--max-groups needs a value"; MAX_GROUPS="$2"; shift 2 ;;
        --self-check) SELF_CHECK=true; shift ;;
        --read-primary) READ_PREF="primary"; shift ;;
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
# Everything that can be refused is refused before the first kubectl call (no secret is read for a run that cannot run).
mongo_validate
[[ "$MAX_TIME_MS" =~ ^[1-9][0-9]{0,6}$ ]] || mongo_die "invalid --max-time-ms (1..9999999)"
[[ "$MAX_GROUPS" =~ ^[1-9][0-9]{0,5}$ ]] || mongo_die "invalid --max-groups (1..999999)"
TENANTS_JSON=""
for t in ${TENANTS[@]+"${TENANTS[@]}"}; do
    [[ "$t" =~ $MONGO_NAME_RE ]] || mongo_die "invalid tenant id: $t"
    TENANTS_JSON="${TENANTS_JSON:+$TENANTS_JSON,}\"$t\""
done
PARAMS_JS="const PARAMS = {\"systemDb\":\"$MONGO_SYSTEM_DB\",\"tenants\":[$TENANTS_JSON],\"maxTimeMs\":$MAX_TIME_MS,\"maxGroups\":$MAX_GROUPS};"
check_guard || mongo_die "guard refused the JavaScript -- not running anything"

mongo_setup assoc-dup-check
echo "Reading MongoDB in $MONGO_CONTEXT ($MONGO_NAMESPACE/$MONGO_POD), system DB $MONGO_SYSTEM_DB, read-only ..." >&2
OUT="$MONGO_WORK/check.out"
if ! mongo_run_js "readPreference=$READ_PREF" "$PARAMS_JS" "$CHECK_JS" "$OUT"; then
    mongo_show_error
    MONGO_PW=""
    mongo_die "check failed"
fi
MONGO_PW=""
grep -q '^END$' "$OUT" || mongo_die "check output incomplete (no END marker)"

PRIV="$(sed -n 's/^PRIV //p' "$OUT" | head -1)"
case "$PRIV" in
    read\ *) ;;
    write\ *) echo "WARNING: MongoDB user $MONGO_USER has write privileges (roles ${PRIV#write }). The check only reads, but a read-only user is preferred (--mongo-user with --secret or --password-file)." >&2 ;;
    *) echo "WARNING: could not read the privileges of MongoDB user $MONGO_USER (connectionStatus); a read-only user is preferred." >&2 ;;
esac
echo "# connection: $(sed -n 's/^CONN //p' "$OUT" | head -1), readPreference=${READ_PREF%%&*}" >&2
printf 'tenant\trole\torigin\ttarget\tcount\tids\tcreated\tidentical\n'
sed -n 's/^GROUP	//p' "$OUT"

{
    echo
    echo "# per tenant: associations (estimated), duplicate groups, extra copies"
    sed -n 's/^SUM	//p' "$OUT" | awk -F'\t' '{ printf "# %-28s associations %s, duplicate groups %s, extra copies %s\n", $1, $2, $3, $4 }'
    sed -n 's/^NODB	//p' "$OUT" | awk -F'\t' '{ printf "# %-28s NO DATABASE (%s)\n", $1, $2 }'
    sed -n 's/^ERROR	//p' "$OUT" | awk -F'\t' '{ printf "# %-28s ERROR %s\n", $1, $2 }'
    sed -n 's/^LIMIT	//p' "$OUT" | awk -F'\t' '{ printf "# %-28s TRUNCATED after %s groups (raise --max-groups)\n", $1, $2 }'
} >&2

INCOMPLETE="$(grep -c -E '^(NODB|ERROR|LIMIT)	' "$OUT" || true)"
NGROUPS="$(grep -c '^GROUP	' "$OUT" || true)"
if [ "$INCOMPLETE" -gt 0 ]; then echo "Result: $NGROUPS duplicate group(s), $INCOMPLETE tenant(s) incomplete (exit 1)" >&2; exit 1; fi
if [ "$NGROUPS" -gt 0 ]; then echo "Result: $NGROUPS duplicate group(s) (exit 2)" >&2; exit 2; fi
echo "Result: no duplicate association (exit 0)" >&2
exit 0
