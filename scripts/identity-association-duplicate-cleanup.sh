#!/usr/bin/env bash
# identity-association-duplicate-cleanup.sh -- removes the extra copies of duplicate associations in ONE tenant.
#
# Input: the output of identity-association-duplicate-check.sh (TSV: tenant, role, origin, target, count, ids, ...),
# edited down to the groups to clean if needed. For the tenant named with --tenant it keeps, per group (origin, role,
# target), the OLDEST document (smallest ObjectId; with --attributes-null-equals-empty in a null-vs-{} group the oldest
# {} copy) and deletes the others by _id. Rows of other tenants are ignored.
#
# Default is a dry run: it prints exactly which _ids it would keep and delete and changes nothing. --apply deletes:
#   1. plan (read only): every group is read again from the database; the run is refused when a group no longer has
#      more than one document, when its documents are not exactly the _ids of the input (stale input), when the copies
#      differ in more than _id, or when the tenant or its database is not found. Only with
#      --attributes-null-equals-empty, copies that differ in nothing but `attributes` being null in some and an empty
#      object {} in the others count as one association: the oldest {} copy is kept, the others are deleted (reason
#      column "null-equals-empty"); any other difference still refuses;
#   2. backup: the full canonical Extended JSON of every document to delete is written to a new local file
#      (--backup-dir, mode 600, never overwritten) and read back; when it is incomplete nothing is deleted;
#   3. apply: everything of step 1 is checked again, the documents to delete must equal the lines of the backup file
#      byte for byte, the kept document must exist right before each delete, and each deleteOne names _id, origin,
#      role and target (writeConcern majority with a 30 s timeout);
#   4. re-check: remaining documents per group (expected 1) and whether the kept document is present.
# The invariant and its abuse cases are in identity-association-duplicate-cleanup.js and docs/tenant-provisioning.md;
# scripts/tests/identity-association-duplicate.test.sh tests each of them.
#
# Restore: every line of the backup file is one document; insert it again with mongosh, e.g.
#   EJSON.parse(line) -> db.getSiblingDB("<db>").getCollection("RtAssociation").insertOne(doc)
#
# Access: kubectl access to the MongoDB namespace (get secret, list pods, exec) and a MongoDB user that may delete in
# the tenant database. On shared clusters only with the developer's go for that cluster, via breakglass or Semaphore.
# Exit codes: 0 = dry run printed / apply done and every group back to one document, 3 = refused (nothing deleted),
# 2 = apply stopped or re-check not clean (see output and backup file), 1 = error.

set -euo pipefail

SCRIPT_NAME="$(basename "$0")"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CLEANUP_JS="$SCRIPT_DIR/identity-association-duplicate-cleanup.js"
# shellcheck source=lib/identity-mongo.sh
. "$SCRIPT_DIR/lib/identity-mongo.sh"

usage() {
    cat <<EOF
Usage: $SCRIPT_NAME --context <kube-context> --tenant <tenant> --input <check-output.tsv> [--apply] [options]
       $SCRIPT_NAME --self-check

Keeps the oldest document of each duplicate association group of one tenant (with --attributes-null-equals-empty in
a group that differs only in attributes null vs {}: the oldest {} copy) and deletes the others. Dry run unless --apply
is given.

  --tenant <id>           The one tenant to clean. Required. Only input rows of this tenant are used.
  --input <file>          Output of identity-association-duplicate-check.sh. Required.
  --apply                 Delete (after the backup). Without it: dry run.
  --attributes-null-equals-empty
                          Treat copies that differ ONLY in attributes null vs {} (empty, no keys) as identical; keep
                          the oldest {} copy (current format) and delete the rest. Any other difference still
                          refuses. Off by default.
  --backup-dir <dir>      Where the backup file is written (default: current directory).
  --max-delete <n>        Refuse when more documents would be deleted (default: 200).
  --max-time-ms <n>       maxTimeMS of every read (default: 30000).
$(mongo_options_help)
  --self-check            Only run the guard over the JavaScript and exit (0 = clean, 1 = refused).
  -h, --help              This help.
EOF
}

# Guard: the shared deny list (no insert/update/replace/drop/create/remove/deleteMany/bulkWrite/findOneAnd*, no
# server commands, no $out/$merge, no dynamic code, no computed member access), no aggregation at all, and exactly one
# deleteOne call, on the RtAssociation handle with a filter that starts with the _id.
cleanup_guard() {
    local refused=0 n
    mongo_deny_guard "$CLEANUP_JS" || refused=1
    if grep -n -E '\.[[:space:]]*aggregate[A-Za-z]*[[:space:]]*\(' "$CLEANUP_JS" >&2; then
        echo "refusing: $(basename "$CLEANUP_JS") contains an aggregation" >&2; refused=1
    fi
    # Any member named delete* counts, called or not, so the one deleteOne cannot be aliased -- except the result field
    # deletedCount, which is no method.
    n="$(grep -o -E '\.[[:space:]]*delete[A-Za-z]*' "$CLEANUP_JS" | grep -c -v -x -F '.deletedCount' || true)"
    if [ "$n" -ne 1 ] || ! grep -q -E 'associations\.deleteOne\(Object\.assign\(\{ _id: d\._id \}, keyOf\(p\.g\)\), \{ writeConcern: \{ w: "majority", wtimeout: 30000 \} \}\)' "$CLEANUP_JS"; then
        grep -n -E '\.[[:space:]]*delete[A-Za-z]*' "$CLEANUP_JS" >&2 || true
        echo "refusing: $(basename "$CLEANUP_JS") must contain exactly the one deleteOne by _id and group key ($n delete members)" >&2
        refused=1
    fi
    # The handle the delete runs on is bound once, to RtAssociation of the tenant's database, and nowhere else.
    n="$(grep -c -E '(^|[^A-Za-z0-9_$.])associations[[:space:]]*=[^=]' "$CLEANUP_JS" || true)"
    if [ "$n" -ne 1 ] || ! grep -q -x -F 'const associations = dbName ? conn.getSiblingDB(dbName).getCollection("RtAssociation") : null;' "$CLEANUP_JS"; then
        echo "refusing: $(basename "$CLEANUP_JS") must bind associations exactly once, to RtAssociation of the tenant database" >&2
        refused=1
    fi
    mongo_handle_guard "$CLEANUP_JS" 'getCollection("RtEntity_SystemTenant")' 'getCollection("RtAssociation")' \
        'getSiblingDB(PARAMS.systemDb)' 'getSiblingDB(dbName)' || refused=1
    return "$refused"
}

TENANT=""
INPUT=""
APPLY=false
ATTR_NULL_EQUALS_EMPTY=false
BACKUP_DIR="."
MAX_DELETE=200
MAX_TIME_MS=30000
SELF_CHECK=false
while [ $# -gt 0 ]; do
    mongo_take_opt "$@"
    if [ "$MONGO_TAKEN" -gt 0 ]; then shift "$MONGO_TAKEN"; continue; fi
    case "$1" in
        --tenant) [ $# -ge 2 ] || mongo_die "--tenant needs a value"; TENANT="$2"; shift 2 ;;
        --input) [ $# -ge 2 ] || mongo_die "--input needs a value"; INPUT="$2"; shift 2 ;;
        --apply) APPLY=true; shift ;;
        --attributes-null-equals-empty) ATTR_NULL_EQUALS_EMPTY=true; shift ;;
        --backup-dir) [ $# -ge 2 ] || mongo_die "--backup-dir needs a value"; BACKUP_DIR="$2"; shift 2 ;;
        --max-delete) [ $# -ge 2 ] || mongo_die "--max-delete needs a value"; MAX_DELETE="$2"; shift 2 ;;
        --max-time-ms) [ $# -ge 2 ] || mongo_die "--max-time-ms needs a value"; MAX_TIME_MS="$2"; shift 2 ;;
        --self-check) SELF_CHECK=true; shift ;;
        -h|--help) usage; exit 0 ;;
        *) mongo_die "unknown argument $1" ;;
    esac
done

if [ "$SELF_CHECK" = true ]; then
    cleanup_guard || mongo_die "guard refused the JavaScript"
    echo "guard: clean" >&2
    exit 0
fi
refused() { echo "REFUSED: $* -- nothing deleted" >&2; exit 3; }

# Everything that can be refused is refused before the first kubectl call.
[ -n "$MONGO_CONTEXT" ] || { usage >&2; mongo_die "--context is required"; }
[ -n "$TENANT" ] || mongo_die "--tenant is required"
[[ "$TENANT" =~ $MONGO_NAME_RE ]] || mongo_die "invalid --tenant"
[ -n "$INPUT" ] && [ -r "$INPUT" ] || mongo_die "--input is required and must be readable"
[[ "$MAX_DELETE" =~ ^[1-9][0-9]{0,4}$ ]] || mongo_die "invalid --max-delete (1..99999)"
[[ "$MAX_TIME_MS" =~ ^[1-9][0-9]{0,6}$ ]] || mongo_die "invalid --max-time-ms (1..9999999)"
mongo_validate
if [ "$APPLY" = true ]; then
    [ -d "$BACKUP_DIR" ] && [ -w "$BACKUP_DIR" ] || mongo_die "--backup-dir $BACKUP_DIR is not a writable directory"
fi

# Input rows of the tenant -> JSON groups. Every value is checked against a strict pattern, so the JSON needs no
# escaping and no value can carry code.
HEX_RE='^[0-9a-f]{24}$'
ROLE_RE='^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'
GROUPS_JSON=""
SEEN_KEYS=" "
SEEN_IDS=" "
NGROUPS=0
OTHER_ROWS=0
LINE_NO=0
while IFS=$'\t' read -r c_tenant c_role c_origin c_target c_count c_ids _rest || [ -n "$c_tenant" ]; do
    LINE_NO=$((LINE_NO + 1))
    c_tenant="${c_tenant%$'\r'}"
    case "$c_tenant" in ''|'#'*|tenant) continue ;; esac
    if [ "$c_tenant" != "$TENANT" ]; then OTHER_ROWS=$((OTHER_ROWS + 1)); continue; fi
    [[ "$c_role" =~ $ROLE_RE ]] || refused "input line $LINE_NO: invalid role"
    [[ "$c_origin" =~ $HEX_RE ]] || refused "input line $LINE_NO: invalid origin"
    [[ "$c_target" =~ $HEX_RE ]] || refused "input line $LINE_NO: invalid target"
    [[ "$c_count" =~ ^[0-9]+$ ]] || refused "input line $LINE_NO: invalid count"
    [ "$c_count" -ge 2 ] || refused "input line $LINE_NO: count $c_count is not a duplicate"
    key="$c_origin/$c_role/$c_target"
    case "$SEEN_KEYS" in *" $key "*) refused "input line $LINE_NO: group $key is listed twice" ;; esac
    SEEN_KEYS="$SEEN_KEYS$key "
    IFS=',' read -r -a ids <<<"${c_ids%$'\r'}"
    [ "${#ids[@]}" -eq "$c_count" ] || refused "input line $LINE_NO: count $c_count but ${#ids[@]} ids"
    ids_json=""
    for id in "${ids[@]}"; do
        [[ "$id" =~ $HEX_RE ]] || refused "input line $LINE_NO: invalid id"
        case "$SEEN_IDS" in *" $id "*) refused "input line $LINE_NO: id $id is listed twice" ;; esac
        SEEN_IDS="$SEEN_IDS$id "
        ids_json="${ids_json:+$ids_json,}\"$id\""
    done
    GROUPS_JSON="${GROUPS_JSON:+$GROUPS_JSON,}{\"o\":\"$c_origin\",\"r\":\"$c_role\",\"t\":\"$c_target\",\"ids\":[$ids_json]}"
    NGROUPS=$((NGROUPS + 1))
done <"$INPUT"
[ "$NGROUPS" -gt 0 ] || refused "the input has no duplicate group of tenant $TENANT ($OTHER_ROWS row(s) of other tenants) -- wrong tenant or wrong file?"
[ "$OTHER_ROWS" -eq 0 ] || echo "Note: $OTHER_ROWS input row(s) of other tenants ignored" >&2

params() { # params <mode> <expect-delete-json>
    printf 'const PARAMS = {"systemDb":"%s","tenant":"%s","mode":"%s","maxTimeMs":%s,"maxDelete":%s,"attrNullEqualsEmpty":%s,"groups":[%s],"expectBackup":[%s]};' \
        "$MONGO_SYSTEM_DB" "$TENANT" "$1" "$MAX_TIME_MS" "$MAX_DELETE" "$ATTR_NULL_EQUALS_EMPTY" "$GROUPS_JSON" "$2"
}
cleanup_guard || mongo_die "guard refused the JavaScript -- not running anything"

mongo_setup assoc-dup-cleanup
QUERY="readPreference=primary&w=majority&wtimeoutMS=30000"
PLAN="$MONGO_WORK/plan.out"
echo "Planning in $MONGO_CONTEXT ($MONGO_NAMESPACE/$MONGO_POD), tenant $TENANT, $NGROUPS group(s), read only ..." >&2
[ "$ATTR_NULL_EQUALS_EMPTY" != true ] || echo "Rule: --attributes-null-equals-empty (attributes null vs {} count as identical; the oldest {} copy is kept)" >&2
if ! mongo_run_js "$QUERY" "$(params plan '')" "$CLEANUP_JS" "$PLAN"; then
    mongo_show_error; MONGO_PW=""; mongo_die "plan failed -- nothing deleted"
fi
grep -q '^END$' "$PLAN" || { MONGO_PW=""; mongo_die "plan output incomplete (no END marker) -- nothing deleted"; }
if grep -q '^REFUSE	' "$PLAN"; then
    MONGO_PW=""
    sed -n 's/^REFUSE	/  /p' "$PLAN" >&2
    refused "the database does not match the input (re-run the check)"
fi

echo "# tenant $TENANT, database $(sed -n 's/^DB	[^	]*	//p' "$PLAN")"
printf 'action\tgroup\tid\tcreated\treason\n'
grep -E '^(KEEP|DELETE)	' "$PLAN"
sed -n 's/^DELETE	[^	]*	\([0-9a-f]*\)	.*/\1/p' "$PLAN" >"$MONGO_WORK/delete.ids"
NDELETE="$(wc -l <"$MONGO_WORK/delete.ids" | tr -d ' ')"
if [ "$APPLY" != true ]; then
    MONGO_PW=""
    echo "Dry run: $NDELETE document(s) would be deleted, nothing changed. Re-run with --apply to delete." >&2
    exit 0
fi

# Backup before any delete: a new file (noclobber, mode 600) with one canonical EJSON document per line, read back and
# compared with the plan. Any difference stops the run.
BACKUP="$BACKUP_DIR/assoc-dup-backup-$TENANT-$(date -u +%Y%m%dT%H%M%SZ).jsonl"
( umask 077; set -o noclobber; sed -n 's/^BACKUP	[0-9a-f]*	//p' "$PLAN" >"$BACKUP" ) 2>/dev/null \
    || { MONGO_PW=""; mongo_die "cannot write the backup file $BACKUP -- nothing deleted"; }
backup_ok=true
[ "$(wc -l <"$BACKUP" | tr -d ' ')" -eq "$NDELETE" ] || backup_ok=false
sed -n 's/^{"_id":{"\$oid":"\([0-9a-f]\{24\}\)"}.*/\1/p' "$BACKUP" >"$MONGO_WORK/backup.ids"
[ "$(sort "$MONGO_WORK/backup.ids")" = "$(sort "$MONGO_WORK/delete.ids")" ] || backup_ok=false
[ "$NDELETE" -gt 0 ] || backup_ok=false
[ "$backup_ok" = true ] || { MONGO_PW=""; mongo_die "backup $BACKUP does not hold every document to delete -- nothing deleted"; }
echo "Backup: $BACKUP ($NDELETE document(s))" >&2

# The apply run gets the backup file itself (each line base64, a JSON-safe alphabet) and deletes only when the
# documents to delete are exactly those lines, byte for byte -- nothing is deleted that is not in the backup as it is.
EXPECT_JSON=""
while IFS= read -r line || [ -n "$line" ]; do
    EXPECT_JSON="${EXPECT_JSON:+$EXPECT_JSON,}\"$(printf '%s' "$line" | base64 | tr -d '\n\r')\""
done <"$BACKUP"
APPLY_OUT="$MONGO_WORK/apply.out"
echo "Deleting ..." >&2
if ! mongo_run_js "$QUERY" "$(params apply "$EXPECT_JSON")" "$CLEANUP_JS" "$APPLY_OUT"; then
    mongo_show_error; MONGO_PW=""
    grep -E '^DELETED	' "$APPLY_OUT" >&2 || true
    # A delete whose majority acknowledgement timed out is applied on the primary but has no DELETED line.
    mongo_die "apply failed -- see the DELETED lines above; a delete may be applied without one (write concern timeout): re-run the check; backup $BACKUP"
fi
MONGO_PW=""
if grep -q '^REFUSE	' "$APPLY_OUT"; then
    sed -n 's/^REFUSE	/  /p' "$APPLY_OUT" >&2
    refused "the database changed between plan and apply (re-run the check)"
fi
grep -E '^(DELETED|ABORT)	' "$APPLY_OUT" || true
printf 'recheck\tgroup\tremaining\tkept present\n'
grep -E '^RECHECK	' "$APPLY_OUT" || true
grep -q '^END$' "$APPLY_OUT" || { echo "apply output incomplete (no END marker); backup $BACKUP" >&2; exit 2; }
NDELETED="$(grep -c '^DELETED	' "$APPLY_OUT" || true)"
if grep -q '^ABORT	' "$APPLY_OUT" || awk -F'\t' '$1 == "RECHECK" && ($3 != "1" || $4 != "yes") { bad = 1 } END { exit !bad }' "$APPLY_OUT"; then
    echo "Result: $NDELETED of $NDELETE deleted, re-check NOT clean (exit 2); backup $BACKUP" >&2
    exit 2
fi
echo "Result: $NDELETED document(s) deleted, every group has exactly its kept document (exit 0); backup $BACKUP" >&2
exit 0
