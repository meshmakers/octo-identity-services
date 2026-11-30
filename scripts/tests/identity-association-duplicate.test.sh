#!/usr/bin/env bash
# Tests for scripts/identity-association-duplicate-check.sh and scripts/identity-association-duplicate-cleanup.sh.
# No cluster needed: a fake kubectl runs the scripts' real in-pod runner locally, and a fake mongosh
# (lib/fake-mongosh.mjs) runs the real JavaScript against an in-memory MongoDB kept in a JSON file.
#   1. guards: both pass their shipped JavaScript and refuse each planted write call, output stage or extra delete;
#   2. check: output contract, exit codes 0/1/2, bounds (maxTimeMS, allowDiskUse false, max groups), secondaryPreferred;
#   3. cleanup: dry run changes nothing; apply keeps the oldest and deletes exactly the backed-up rest; and every abuse
#      case of the invariant (wrong tenant, stale input, copy appeared, kept copy vanished, backup broken or not
#      writable, not identical, over the limit) is refused without deleting anything (or stops before the last copy).
# Run: bash scripts/tests/identity-association-duplicate.test.sh   (needs bash, node)

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$(cd "$HERE/.." && pwd)"
CHECK="identity-association-duplicate-check"
CLEANUP="identity-association-duplicate-cleanup"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/assoc-dup-test.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

FAILED=0
PASSED=0
ok() { PASSED=$((PASSED + 1)); echo "ok - $*"; }
fail() {
    FAILED=$((FAILED + 1)); echo "not ok - $*"
    if [ "${TEST_VERBOSE:-0}" = 1 ]; then echo "  rc=${RC:-}"; sed "s/^/  out: /" "$TMP/out" 2>/dev/null | head -8; sed "s/^/  err: /" "$TMP/err" 2>/dev/null | head -8; sed "s/^/  ops: /" "$FAKE_OPS" 2>/dev/null | head -4; fi
}
check() { local name="$1"; shift; if "$@"; then ok "$name"; else fail "$name"; fi; }

export FAKE_PW="fake-pw-4711"
FAKEBIN="$TMP/bin"
mkdir -p "$FAKEBIN"
cat >"$FAKEBIN/kubectl" <<'FAKE'
#!/usr/bin/env bash
echo "kubectl $*" >>"$FAKE_LOG"
for a in "$@"; do case "$a" in *"$FAKE_PW"*) echo "PASSWORD-IN-ARGV" >>"$FAKE_LOG"; exit 9 ;; esac; done
case " $* " in
    *" get pods "*) printf 'pod/octo-mongodb-arb-0\npod/octo-mongodb-0\n' ;;
    *" get secret "*) printf '%s' "$FAKE_PW" | base64 ;;
    *" exec "*) while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do shift; done; shift; exec "$@" ;;
    *) echo "unexpected kubectl call" >&2; exit 7 ;;
esac
FAKE
cat >"$FAKEBIN/mongosh" <<FAKE
#!/usr/bin/env bash
[ "\$#" -eq 3 ] && [ "\$1" = "--quiet" ] && [ "\$2" = "--nodb" ] && [[ "\$3" == *.js ]] || { echo "unexpected mongosh args: \$*" >&2; exit 6; }
exec node "$HERE/lib/fake-mongosh.mjs" "\$3"
FAKE
# Fake date: FAKE_DATE fixes the timestamp in the backup file name (to provoke a name collision); otherwise real date.
REAL_DATE="$(command -v date)"
cat >"$FAKEBIN/date" <<FAKE
#!/usr/bin/env bash
if [ -n "\${FAKE_DATE:-}" ]; then echo "\$FAKE_DATE"; else exec "$REAL_DATE" "\$@"; fi
FAKE
chmod +x "$FAKEBIN/kubectl" "$FAKEBIN/mongosh" "$FAKEBIN/date"

# --- fixture ---------------------------------------------------------------------------------------------------------
# acme: group A (2 identical copies), group B (3 identical copies), group C (2 copies, rtState differs), one
# single association. clean: one association. gone: listed tenant without database. ObjectId prefixes 65/66/67 order
# the copies by creation time (650... is the oldest).
ROLE="System.Identity/AssignedRole"
G="660000000000000000000040"
A1=650000000000000000000a01; A2=660000000000000000000a02
B1=650000000000000000000b01; B2=660000000000000000000b02; B3=670000000000000000000b03
C1=650000000000000000000c01; C2=660000000000000000000c02
TA=660000000000000000000001; TB=660000000000000000000002; TC=660000000000000000000003; TD=660000000000000000000004
assoc() { # assoc <id> <target> [rtState]
    printf '{"_id":{"$oid":"%s"},"associationRoleId":"%s","originCkTypeId":"System.Identity/Group","originRtId":{"$oid":"%s"},"targetCkTypeId":"System.Identity/Role","targetRtId":{"$oid":"%s"}%s}' \
        "$1" "$ROLE" "$G" "$2" "${3:+,\"rtState\":$3}"
}
cat >"$TMP/fixture.json" <<EOF
{
 "octosystem": {
  "RtEntity_SystemTenant": [
   {"_id":{"\$oid":"640000000000000000000001"},"attributes":{"tenantId":"acme","databaseName":"acme"}},
   {"_id":{"\$oid":"640000000000000000000002"},"attributes":{"tenantId":"clean"}},
   {"_id":{"\$oid":"640000000000000000000003"},"attributes":{"tenantId":"gone","databaseName":"gone"}}
  ],
  "RtAssociation": [$(assoc 650000000000000000000e01 "$TA")]
 },
 "acme": {
  "RtAssociation": [
   $(assoc "$A2" "$TA"), $(assoc "$A1" "$TA"),
   $(assoc "$B3" "$TB"), $(assoc "$B1" "$TB"), $(assoc "$B2" "$TB"),
   $(assoc "$C1" "$TC"), $(assoc "$C2" "$TC" 1),
   $(assoc 650000000000000000000d01 "$TD")
  ]
 },
 "clean": { "RtAssociation": [$(assoc 650000000000000000000f01 "$TA")] }
}
EOF

# run <script> <args...>: runs a script against the fakes with a fresh copy of the fixture unless KEEP_DB=1; sets RC,
# OUT, ERR, LOG (kubectl argv), OPS (mongo operations).
export FAKE_DB="$TMP/db.json" FAKE_OPS="$TMP/ops.log" FAKE_LOG="$TMP/kubectl.log"
run() {
    local script="$1"; shift
    [ "${KEEP_DB:-0}" = 1 ] || cp "$TMP/fixture.json" "$FAKE_DB"
    : >"$FAKE_OPS"; : >"$FAKE_LOG"
    set +e
    PATH="$FAKEBIN:$PATH" bash "$SRC/$script.sh" --context fake-ctx "$@" >"$TMP/out" 2>"$TMP/err"
    RC=$?
    set -e
    OUT="$(cat "$TMP/out")"; ERR="$(cat "$TMP/err")"; LOG="$(cat "$FAKE_LOG")"; OPS="$(cat "$FAKE_OPS")"
}
ids_in_db() { # ids_in_db <db> <target>: _ids of the associations to that target, sorted
    node -e 'const d=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));
        console.log((d[process.argv[2]].RtAssociation||[]).filter(a=>a.targetRtId.$oid===process.argv[3]).map(a=>a._id.$oid).sort().join(","))' \
        "$FAKE_DB" "$1" "$2"
}
export -f ids_in_db
no_secret_leak() { ! grep -q 'PASSWORD-IN-ARGV' <<<"$LOG" && ! grep -q "$FAKE_PW" "$TMP/out" "$TMP/err"; }

# --- 1. guards -------------------------------------------------------------------------------------------------------
copy_scripts() { mkdir -p "$1/lib"; cp "$SRC/$CHECK".* "$SRC/$CLEANUP".* "$1/"; cp "$SRC/lib/identity-mongo.sh" "$1/lib/"; }
check "check guard passes the shipped JavaScript" bash "$SRC/$CHECK.sh" --self-check
check "cleanup guard passes the shipped JavaScript" bash "$SRC/$CLEANUP.sh" --self-check

CHECK_PLANTED=(
    'd.getCollection("x").insertOne({});'
    'd.getCollection("x").deleteOne({});'
    'd.getCollection("x").deleteMany({});'
    'd.getCollection("x").updateMany({}, {});'
    'd.getCollection("x").findOneAndDelete({});'
    'd.getCollection("x").aggregate([{ $out: "y" }], { maxTimeMS: 1, allowDiskUse: false });'
    'const stage = { $merge: { into: "y" } };'
    'const stage = { $lookup: { from: "y" } };'
    'const f = { $function: { body: "x" } };'
    'const w = { $where: "1" };'
    'd.getCollection("x").bulkWrite([]);'
    'd.runCommand({ delete: "x" });'
    'd.getCollection("x")["insertOne"]({});'
    'eval("1");'
    'const { insertOne: put } = d.getCollection("RtAssociation");'
    'const put = d.getCollection("RtAssociation").insertOne;'
    'const { deleteOne } = d.getCollection("RtAssociation");'
    'const del = d.getCollection("RtAssociation").deleteOne;'
    'put.call(d.getCollection("RtAssociation"), {});'
    'const n = "RtEntity_SystemIdentityClient"; d.getCollection(n).find({}, { _id: 1 });'
    'const gc = d.getCollection;'
    'conn.getMongo().getDB("admin");'
    'with (d) { getCollectionNames(); }'
    'insertOne({});'
    'd.getCollection("RtAssociation").aggregate([], { maxTimeMS: PARAMS.maxTimeMs, allowDiskUse: true });'
)
i=0
for call in "${CHECK_PLANTED[@]}"; do
    i=$((i + 1)); dir="$TMP/guard-c$i"; copy_scripts "$dir"
    printf '%s\n' "$call" >>"$dir/$CHECK.js"
    if bash "$dir/$CHECK.sh" --self-check >/dev/null 2>&1; then fail "check guard missed: $call"; else ok "check guard trips on: $call"; fi
done
dir="$TMP/guard-c-disk"; copy_scripts "$dir"
sed 's/allowDiskUse: false/allowDiskUse: true/' "$dir/$CHECK.js" >"$dir/x" && mv "$dir/x" "$dir/$CHECK.js"
if bash "$dir/$CHECK.sh" --self-check >/dev/null 2>&1; then fail "check guard accepts allowDiskUse: true"; else ok "check guard refuses an aggregation without allowDiskUse: false"; fi
for variant in 'allowDiskUse: false || true' 'allowDiskUse: falsy'; do
    dir="$TMP/guard-c-disk-v"; rm -rf "$dir"; copy_scripts "$dir"
    sed "s/allowDiskUse: false/$variant/" "$dir/$CHECK.js" >"$dir/x" && mv "$dir/x" "$dir/$CHECK.js"
    if bash "$dir/$CHECK.sh" --self-check >/dev/null 2>&1; then fail "check guard accepts $variant"; else ok "check guard refuses $variant"; fi
done
dir="$TMP/guard-c-disk-gone"; copy_scripts "$dir"
sed 's/, allowDiskUse: false//' "$dir/$CHECK.js" >"$dir/x" && mv "$dir/x" "$dir/$CHECK.js"
if bash "$dir/$CHECK.sh" --self-check >/dev/null 2>&1; then fail "check guard accepts an aggregation without allowDiskUse"; else ok "check guard refuses an aggregation whose allowDiskUse option was removed"; fi

CLEANUP_PLANTED=(
    'associations.insertOne({});'
    'associations.deleteMany({});'
    'associations.deleteOne({});'
    'associations.remove({});'
    'associations.updateOne({}, {});'
    'associations.replaceOne({}, {});'
    'associations.findOneAndDelete({});'
    'associations.bulkWrite([]);'
    'associations.drop();'
    'associations.aggregate([]);'
    'const s = { $out: "y" };'
    'conn.getSiblingDB("x").getCollection("RtEntity_SystemIdentityClient").find({});'
    'conn.getSiblingDB("x").dropDatabase();'
    'associations["deleteOne"]({});'
    'const { insertOne: put } = associations; put.call(associations, {});'
    'const put = associations.insertOne;'
    'const del = associations.deleteOne; del({});'
    'const { deleteOne: del } = associations;'
    'const reg = conn.getSiblingDB(PARAMS.systemDb).getCollection("RtEntity_SystemTenant"); reg.deleteOne(Object.assign({ _id: d._id }, keyOf(p.g)), { writeConcern: { w: "majority", wtimeout: 30000 } });'
    'associations = conn.getSiblingDB(PARAMS.systemDb).getCollection("RtEntity_SystemTenant");'
    'const n = "RtAssociation"; conn.getSiblingDB("admin").getCollection(n);'
    'const f = associations.findOne.bind(associations);'
    'with (associations) { find({}); }'
    'deleteMany({});'
)
i=0
for call in "${CLEANUP_PLANTED[@]}"; do
    i=$((i + 1)); dir="$TMP/guard-d$i"; copy_scripts "$dir"
    printf '%s\n' "$call" >>"$dir/$CLEANUP.js"
    if bash "$dir/$CLEANUP.sh" --self-check >/dev/null 2>&1; then fail "cleanup guard missed: $call"; else ok "cleanup guard trips on: $call"; fi
done
dir="$TMP/guard-d-filter"; copy_scripts "$dir"
sed 's/associations.deleteOne(Object.assign({ _id: d._id }, keyOf(p.g))/associations.deleteOne(keyOf(p.g)/' "$dir/$CLEANUP.js" >"$dir/x" && mv "$dir/x" "$dir/$CLEANUP.js"
if bash "$dir/$CLEANUP.sh" --self-check >/dev/null 2>&1; then fail "cleanup guard accepts a delete without _id"; else ok "cleanup guard refuses a delete filter without the _id"; fi

dir="$TMP/guard-run"; copy_scripts "$dir"
printf '%s\n' 'd.getCollection("x").insertOne({});' >>"$dir/$CHECK.js"
cp "$TMP/fixture.json" "$FAKE_DB"; : >"$FAKE_LOG"
set +e; PATH="$FAKEBIN:$PATH" bash "$dir/$CHECK.sh" --context fake-ctx >/dev/null 2>&1; rc=$?; set -e
if [ "$rc" -eq 1 ] && [ ! -s "$FAKE_LOG" ]; then ok "refused check exits 1 before any kubectl call"; else fail "refused check: rc=$rc"; fi

# --- 2. check --------------------------------------------------------------------------------------------------------
HEADER="$(printf 'tenant\trole\torigin\ttarget\tcount\tids\tcreated\tidentical')"
run "$CHECK" acme clean
cp "$TMP/out" "$TMP/check.tsv"
ROW_A="$(printf 'acme\t%s\t%s\t%s\t2\t%s,%s\t' "$ROLE" "$G" "$TA" "$A1" "$A2")"
ROW_B="$(printf 'acme\t%s\t%s\t%s\t3\t%s,%s,%s\t' "$ROLE" "$G" "$TB" "$B1" "$B2" "$B3")"
check "check: duplicates -> exit 2, header first" test "$RC" -eq 2 -a "$(head -1 "$TMP/out")" = "$HEADER"
check "check: group A with ids oldest first, creation times, identical" \
    grep -q -F "${ROW_A}2023-09-12T06:06:56.000Z,2024-03-24T10:27:12.000Z	yes" "$TMP/out"
check "check: group B with three copies" grep -q -F "$ROW_B" "$TMP/out"
check "check: group C differs in rtState" grep -q -E "	$C1,$C2	.*	no:rtState$" "$TMP/out"
check "check: single associations and the clean tenant are not reported" test "$(wc -l <"$TMP/out")" -eq 4
check "check: per-tenant summary" grep -q 'acme  *associations 8, duplicate groups 3, extra copies 4' <<<"$ERR"
check "check: aggregation bounded (maxTimeMS, allowDiskUse false, group/match/sort/limit only)" \
    grep -q 'aggregate acme.RtAssociation maxTimeMS=60000 allowDiskUse=false stages=$group,$match,$sort,$limit' <<<"$OPS"
check "check: every find carries maxTimeMS and a projection" bash -c '! grep -E "^find" <<<"$1" | grep -v -E "proj=yes maxTimeMS=60000$" | grep -q .' _ "$OPS"
check "check: no write operation" bash -c '! grep -q -E "deleteOne|insert|update" <<<"$1"' _ "$OPS"
check "check: replica set read with secondaryPreferred" grep -q 'replicaSet=rs0&readPreference=secondaryPreferred&maxStalenessSeconds=90' <<<"$OPS"
check "check: password only on stdin" no_secret_leak
check "check: read-only user -> no privilege warning" bash -c '! grep -q WARNING <<<"$1" && grep -q "connectionStatus showPrivileges" <<<"$2"' _ "$ERR" "$OPS"

run "$CHECK" --read-primary acme
check "check --read-primary (after a cleanup): replica set read with readPreference=primary, never a secondary" \
    bash -c '[ "$1" -eq 2 ] && grep -q "replicaSet=rs0&readPreference=primary$" <<<"$2" && ! grep "replicaSet=" <<<"$2" | grep -q secondary && grep -q "readPreference=primary$" <<<"$3"' _ "$RC" "$OPS" "$ERR"
FAKE_PRIVS=write run "$CHECK" acme
check "check: user with write privileges -> warning at start (read-only user preferred), check still runs" \
    bash -c '[ "$1" -eq 2 ] && grep -q "WARNING: MongoDB user .* has write privileges (roles root@admin).*read-only user is preferred" <<<"$2"' _ "$RC" "$ERR"

run "$CHECK" clean
check "check: tenant without duplicates -> exit 0, header only" test "$RC" -eq 0 -a "$OUT" = "$HEADER"
run "$CHECK"
check "check: all tenants by default, a tenant without database -> exit 1" \
    bash -c '[ "$1" -eq 1 ] && grep -q "gone  *NO DATABASE" <<<"$2" && grep -q "octosystem  *associations 1" <<<"$2"' _ "$RC" "$ERR"
FAKE_AGG_ERROR=acme run "$CHECK" acme clean
check "check: aggregation error (memory limit without disk use) -> ERROR line, exit 1" \
    bash -c '[ "$1" -eq 1 ] && grep -q "acme  *ERROR QueryExceededMemoryLimitNoDiskUseAllowed" <<<"$2"' _ "$RC" "$ERR"
run "$CHECK" --max-groups 1 --max-time-ms 5000 acme
check "check: --max-groups truncates and exits 1; --max-time-ms reaches every operation" \
    bash -c '[ "$1" -eq 1 ] && [ "$(wc -l <<<"$2")" -eq 2 ] && grep -q TRUNCATED <<<"$3" && grep -q "maxTimeMS=5000 allowDiskUse=false" <<<"$4"' _ "$RC" "$OUT" "$ERR" "$OPS"
run "$CHECK" --max-time-ms 0
check "check: invalid --max-time-ms refused before kubectl" test "$RC" -eq 1 -a ! -s "$FAKE_LOG"
run "$CHECK" 'bad"tenant'
check "check: tenant id with a quote refused before kubectl" test "$RC" -eq 1 -a ! -s "$FAKE_LOG"

# --- 3. cleanup ------------------------------------------------------------------------------------------------------
grep -v -F "	$C1,$C2	" "$TMP/check.tsv" >"$TMP/ab.tsv"      # groups A and B only
BK="$TMP/backup"; mkdir -p "$BK"
db_unchanged() { cmp -s "$TMP/fixture.json" "$FAKE_DB" || [ "$(ids_in_db acme "$TA")" = "$A1,$A2" -a "$(ids_in_db acme "$TB")" = "$B1,$B2,$B3" ]; }
no_delete() { ! grep -q deleteOne <<<"$OPS"; }

run "$CLEANUP" --tenant acme --input "$TMP/ab.tsv" --backup-dir "$BK"
check "cleanup dry run: exit 0, keeps the oldest, lists the rest" \
    bash -c '[ "$1" -eq 0 ] && grep -q "^KEEP	.*	$3	" <<<"$2" && grep -q "^DELETE	.*	$4	" <<<"$2" && grep -q "^DELETE	.*	$5	" <<<"$2" && grep -q "^DELETE	.*	$6	" <<<"$2" && ! grep -q "^DELETE	.*	$7	" <<<"$2"' \
    _ "$RC" "$OUT" "$A1" "$A2" "$B2" "$B3" "$B1"
check "cleanup dry run: no delete, no backup file, database unchanged" bash -c '! grep -q deleteOne <<<"$1" && [ -z "$(ls "$2")" ]' _ "$OPS" "$BK"
check "cleanup dry run: reads the primary" grep -q 'readPreference=primary&w=majority' <<<"$OPS"

run "$CLEANUP" --tenant clean --input "$TMP/ab.tsv" --backup-dir "$BK" --apply
check "abuse: wrong tenant (no row of it in the input) -> exit 3 before kubectl" \
    bash -c '[ "$1" -eq 3 ] && grep -q "wrong tenant" <<<"$2" && [ ! -s "$3" ]' _ "$RC" "$ERR" "$FAKE_LOG"

sed "s/^acme	/ghost	/" "$TMP/ab.tsv" >"$TMP/ghost.tsv"
run "$CLEANUP" --tenant ghost --input "$TMP/ghost.tsv" --backup-dir "$BK" --apply
check "abuse: tenant unknown in the system database -> exit 3, nothing deleted" \
    bash -c '[ "$1" -eq 3 ] && grep -q "ghost has 0 entries" <<<"$2"' _ "$RC" "$ERR"
check "abuse: unknown tenant deletes nothing" no_delete

run "$CLEANUP" --tenant acme --input "$TMP/check.tsv" --backup-dir "$BK" --apply
check "abuse: copies that differ in more than _id refuse the whole run" \
    bash -c '[ "$1" -eq 3 ] && grep -q "copies differ in more than _id" <<<"$2"' _ "$RC" "$ERR"
check "abuse: not identical -> nothing deleted, database unchanged" bash -c 'no_delete() { ! grep -q deleteOne <<<"$1"; }; no_delete "$1" && cmp -s "$2" "$3"' _ "$OPS" "$TMP/fixture.json" "$FAKE_DB"

sed "s/$A2/670000000000000000000a99/" "$TMP/ab.tsv" >"$TMP/stale-ids.tsv"
run "$CLEANUP" --tenant acme --input "$TMP/stale-ids.tsv" --backup-dir "$BK" --apply
check "abuse: stale input (ids differ from the database) -> exit 3, nothing deleted" \
    bash -c '[ "$1" -eq 3 ] && grep -q "stale input" <<<"$2" && ! grep -q deleteOne <<<"$3"' _ "$RC" "$ERR" "$OPS"

run "$CLEANUP" --tenant acme --input "$TMP/ab.tsv" --backup-dir "$BK" --apply --max-delete 2
check "abuse: more deletes than --max-delete -> exit 3" bash -c '[ "$1" -eq 3 ] && grep -q "more than --max-delete 2" <<<"$2" && ! grep -q deleteOne <<<"$3"' _ "$RC" "$ERR" "$OPS"

run "$CLEANUP" --tenant acme --input "$TMP/ab.tsv" --backup-dir "$TMP/no-such-dir" --apply
check "abuse: backup directory missing -> exit 1 before kubectl" test "$RC" -eq 1 -a ! -s "$FAKE_LOG"

FAKE_CORRUPT_BACKUP=1 run "$CLEANUP" --tenant acme --input "$TMP/ab.tsv" --backup-dir "$BK" --apply
check "abuse: backup incomplete -> exit 1, no apply run, database unchanged" \
    bash -c '[ "$1" -eq 1 ] && grep -q "does not hold every document" <<<"$2" && ! grep -q deleteOne <<<"$3" && [ "$(grep -c "^connect" <<<"$3")" -eq 2 ] && cmp -s "$4" "$5"' \
    _ "$RC" "$ERR" "$OPS" "$TMP/fixture.json" "$FAKE_DB"
rm -f "$BK"/*

: >"$BK/assoc-dup-backup-acme-20261130T120000Z.jsonl"
FAKE_DATE=20261130T120000Z run "$CLEANUP" --tenant acme --input "$TMP/ab.tsv" --backup-dir "$BK" --apply
check "abuse: backup file cannot be written (name exists) -> exit 1, not overwritten, no apply run" \
    bash -c '[ "$1" -eq 1 ] && grep -q "cannot write the backup file" <<<"$2" && [ ! -s "$4" ] && ! grep -q deleteOne <<<"$3" && [ "$(grep -c "^connect" <<<"$3")" -eq 2 ]' \
    _ "$RC" "$ERR" "$OPS" "$BK/assoc-dup-backup-acme-20261130T120000Z.jsonl"
rm -f "$BK"/*

FAKE_APPLY_MUTATE="{\"db\":\"acme\",\"target\":\"$TA\",\"set\":{\"targetCkAttributeIds\":[\"System/Changed\"]}}" \
    run "$CLEANUP" --tenant acme --input "$TMP/ab.tsv" --backup-dir "$BK" --apply
check "abuse: copies changed (alike) between plan and apply -> exit 3, nothing deleted (backup would be stale)" \
    bash -c '[ "$1" -eq 3 ] && grep -q "not exactly the backed-up ones" <<<"$2" && ! grep -q deleteOne <<<"$3"' _ "$RC" "$ERR" "$OPS"
rm -f "$BK"/*

FAKE_APPLY_INSERT="$(printf '{"__db":"acme",%s' "$(assoc 680000000000000000000a03 "$TA" | cut -c2-)")" \
    run "$CLEANUP" --tenant acme --input "$TMP/ab.tsv" --backup-dir "$BK" --apply
check "abuse: a copy appears between plan and apply -> exit 3, nothing deleted" \
    bash -c '[ "$1" -eq 3 ] && grep -q "changed between plan and apply" <<<"$2" && ! grep -q deleteOne <<<"$3"' _ "$RC" "$ERR" "$OPS"
rm -f "$BK"/*

# The window the documented quiet-window rule covers: a revoke deletes the kept copy after its existence check and
# before the delete of the last other copy. The group ends empty, which is what the revoke asked for; the run must not
# claim success but report it (re-check 0 / no, exit 2).
FAKE_REVOKE="$A1@$A2" run "$CLEANUP" --tenant acme --input "$TMP/ab.tsv" --backup-dir "$BK" --apply
check "abuse: concurrent revoke of the kept copy right before the last delete -> re-check 0/no, exit 2 (reported, not hidden)" \
    bash -c '[ "$1" -eq 2 ] && grep -q "^RECHECK	.*$3	0	no$" <<<"$2" && grep -q "re-check NOT clean" <<<"$4" && [ -z "$(ids_in_db acme "$3")" ]' \
    _ "$RC" "$OUT" "$TA" "$ERR"
rm -f "$BK"/*

# Majority write concern timeout: the delete is applied on the primary but not acknowledged in time; mongosh throws.
FAKE_WC_TIMEOUT=1 run "$CLEANUP" --tenant acme --input "$TMP/ab.tsv" --backup-dir "$BK" --apply
check "abuse: write concern timeout -> exit 1, says a delete may be applied without a DELETED line, backup kept, 30 s bound" \
    bash -c '[ "$1" -eq 1 ] && grep -q "a delete may be applied without one" <<<"$2" && [ "$(wc -l <"$(ls "$3"/*.jsonl)")" -eq 3 ] && grep -q "wtimeout=30000" <<<"$4" && grep -q "wtimeoutMS=30000" <<<"$4"' \
    _ "$RC" "$ERR" "$BK" "$OPS"
rm -f "$BK"/*

FAKE_VANISH="$A1" run "$CLEANUP" --tenant acme --input "$TMP/ab.tsv" --backup-dir "$BK" --apply
check "abuse: kept copy vanishes during apply -> ABORT, exit 2, its last copy is not deleted" \
    bash -c '[ "$1" -eq 2 ] && grep -q "^ABORT	.*kept document $3 disappeared" <<<"$2" && [ "$(ids_in_db acme 660000000000000000000001)" = "$4" ]' \
    _ "$RC" "$OUT" "$A1" "$A2"
rm -f "$BK"/*

run "$CLEANUP" --tenant acme --input "$TMP/ab.tsv" --backup-dir "$BK" --apply
BACKUP_FILE="$(ls "$BK"/assoc-dup-backup-acme-*.jsonl 2>/dev/null | head -1)"
check "cleanup apply: exit 0, three deleted" bash -c '[ "$1" -eq 0 ] && [ "$(grep -c "^DELETED	" <<<"$2")" -eq 3 ]' _ "$RC" "$OUT"
check "cleanup apply: only the oldest copy of each group remains, other associations untouched" \
    bash -c '[ "$(ids_in_db acme "$1")" = "$2" ] && [ "$(ids_in_db acme "$3")" = "$4" ] && [ "$(ids_in_db acme "$5")" = "$6,$7" ] && [ "$(ids_in_db acme 660000000000000000000004)" = 650000000000000000000d01 ]' \
    _ "$TA" "$A1" "$TB" "$B1" "$TC" "$C1" "$C2"
check "cleanup apply: backup holds the full documents of exactly the deleted ids" \
    bash -c '[ -n "$1" ] && [ "$(sed -n "s/^{\"_id\":{\"\$oid\":\"\([0-9a-f]*\)\"}.*/\1/p" "$1" | sort | paste -s -d, -)" = "$2,$3,$4" ] && grep -q "\"originCkTypeId\":\"System.Identity/Group\"" "$1"' \
    _ "$BACKUP_FILE" "$A2" "$B2" "$B3"
check "cleanup apply: each delete names _id and the group key, writeConcern majority" \
    bash -c '[ "$(grep -c "deleteOne acme.RtAssociation filter=_id,originRtId,associationRoleId,targetRtId w=majority" <<<"$1")" -eq 3 ]' _ "$OPS"
check "cleanup apply: re-check shows one remaining, kept present" \
    bash -c '[ "$(grep -c "^RECHECK	.*	1	yes$" <<<"$1")" -eq 2 ]' _ "$OUT"
check "cleanup apply: password only on stdin" no_secret_leak

KEEP_DB=1 run "$CLEANUP" --tenant acme --input "$TMP/ab.tsv" --backup-dir "$BK" --apply
check "abuse: the same input again (groups no longer duplicate) -> exit 3, nothing deleted" \
    bash -c '[ "$1" -eq 3 ] && grep -q "no longer duplicate" <<<"$2" && ! grep -q deleteOne <<<"$3"' _ "$RC" "$ERR" "$OPS"

printf 'acme\t%s\t%s\t%s\t3\t%s,%s\n' "$ROLE" "$G" "$TA" "$A1" "$A2" >"$TMP/bad-count.tsv"
run "$CLEANUP" --tenant acme --input "$TMP/bad-count.tsv" --backup-dir "$BK"
check "abuse: count and ids disagree in the input -> exit 3 before kubectl" test "$RC" -eq 3 -a ! -s "$FAKE_LOG"
printf 'acme\t%s\t%s\t%s\t2\t%s,"x");drop\n' "$ROLE" "$G" "$TA" "$A1" >"$TMP/bad-id.tsv"
run "$CLEANUP" --tenant acme --input "$TMP/bad-id.tsv" --backup-dir "$BK"
check "abuse: code in an id -> exit 3 before kubectl" test "$RC" -eq 3 -a ! -s "$FAKE_LOG"
{ cat "$TMP/ab.tsv"; tail -1 "$TMP/ab.tsv"; } >"$TMP/twice.tsv"
run "$CLEANUP" --tenant acme --input "$TMP/twice.tsv" --backup-dir "$BK"
check "abuse: a group listed twice -> exit 3 before kubectl" test "$RC" -eq 3 -a ! -s "$FAKE_LOG"

echo "$PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]
