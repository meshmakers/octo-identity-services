#!/usr/bin/env bash
# End-to-end run of the association duplicate check and cleanup against a REAL MongoDB (manual, needs Docker).
#
# Starts a throwaway single-node replica set (container $E2E_CONTAINER, image $E2E_IMAGE, no host port), creates the
# script user with a password generated into a private temp file, writes a tenant with duplicate associations, and runs
# the unchanged scripts through a kubectl shim that turns "kubectl exec" into "docker exec" on that container:
# check -> cleanup dry run -> refused cases -> apply -> re-check -> check again. Stops (and so removes) only its own
# container. The fast tests with an in-memory MongoDB are in identity-association-duplicate.test.sh; this run proves
# the mongosh API calls and the BSON round trip of the backup on a real server.
# Run: bash scripts/tests/identity-association-duplicate.e2e.sh   (needs bash, docker; ~1 min)

set -euo pipefail
export MSYS_NO_PATHCONV=1

HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$(cd "$HERE/.." && pwd)"
E2E_CONTAINER="${E2E_CONTAINER:-assocdup-e2e-mongo}"
E2E_IMAGE="${E2E_IMAGE:-mongo:8.0.12}"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/assoc-dup-e2e.XXXXXX")"
cleanup() { docker stop "$E2E_CONTAINER" >/dev/null 2>&1 || true; rm -rf "$TMP"; }
trap cleanup EXIT

FAILED=0; PASSED=0
ok() { PASSED=$((PASSED + 1)); echo "ok - $*"; }
fail() { FAILED=$((FAILED + 1)); echo "not ok - $*"; sed 's/^/  | /' "$TMP/out" "$TMP/err" 2>/dev/null | head -20; }
check() { local name="$1"; shift; if "$@"; then ok "$name"; else fail "$name"; fi; }
# msh: runs the JavaScript on stdin as a file in the container (stdin into mongosh itself would start its REPL).
msh() { docker exec -i "$E2E_CONTAINER" sh -c 'cat >/tmp/e2e-query.js && mongosh --quiet --nodb /tmp/e2e-query.js'; }

docker run -d --rm --name "$E2E_CONTAINER" "$E2E_IMAGE" --replSet rs0 --bind_ip_all >/dev/null
docker exec "$E2E_CONTAINER" sh -c 'i=0; until mongosh --quiet --eval "db.adminCommand({ ping: 1 }).ok" >/dev/null 2>&1; do i=$((i+1)); [ $i -lt 60 ] || exit 1; sleep 1; done'
docker exec "$E2E_CONTAINER" mongosh --quiet --eval 'rs.initiate({ _id: "rs0", members: [{ _id: 0, host: "localhost:27017" }] })' >/dev/null
docker exec "$E2E_CONTAINER" sh -c 'i=0; until mongosh --quiet --eval "db.hello().isWritablePrimary" | grep -q true; do i=$((i+1)); [ $i -lt 60 ] || exit 1; sleep 1; done'

# The script user's password: generated here, never printed, handed to the scripts with --password-file.
( umask 077; head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32 >"$TMP/pw"; echo >>"$TMP/pw" )
docker exec -i "$E2E_CONTAINER" mongosh --quiet --eval '
    const pw = require("fs").readFileSync(0, "utf8").split("\n")[0];
    db.getSiblingDB("admin").createUser({ user: "octo-system-admin", pwd: pw, roles: ["root"] });' <"$TMP/pw" >/dev/null

# Fixture: system tenant (one association), tenant acme: group A 2 copies, group B 3 copies (all identical, with
# an array field), group C 2 copies that differ in rtState, one single association; tenant clean: one association.
docker exec -i "$E2E_CONTAINER" mongosh --quiet >/dev/null <<'JS'
const G = ObjectId("660000000000000000000040");
const a = (id, target, extra) => Object.assign({ _id: ObjectId(id), associationRoleId: "System.Identity/AssignedRole",
    originCkTypeId: "System.Identity/Group", originRtId: G, targetCkTypeId: "System.Identity/Role",
    targetRtId: ObjectId(target), targetCkAttributeIds: ["System/Name"] }, extra || {});
const sys = db.getSiblingDB("octosystem");
sys.getCollection("RtEntity_SystemTenant").insertMany([
    { _id: ObjectId("640000000000000000000001"), ckTypeId: "System/Tenant", attributes: { tenantId: "acme", databaseName: "acme" } },
    { _id: ObjectId("640000000000000000000002"), ckTypeId: "System/Tenant", attributes: { tenantId: "clean" } }]);
sys.getCollection("RtAssociation").insertOne(a("650000000000000000000e01", "660000000000000000000001"));
db.getSiblingDB("acme").getCollection("RtAssociation").insertMany([
    a("660000000000000000000a02", "660000000000000000000001"), a("650000000000000000000a01", "660000000000000000000001"),
    a("670000000000000000000b03", "660000000000000000000002"), a("650000000000000000000b01", "660000000000000000000002"),
    a("660000000000000000000b02", "660000000000000000000002"),
    a("650000000000000000000c01", "660000000000000000000003"), a("660000000000000000000c02", "660000000000000000000003", { rtState: 1 }),
    a("650000000000000000000d01", "660000000000000000000004")]);
db.getSiblingDB("clean").getCollection("RtAssociation").insertOne(a("650000000000000000000f01", "660000000000000000000001"));
// Tenant attr (--attributes-null-equals-empty): E null/{}; I null/{}/{} (oldest {} is ...1202); F {}/{"a":1}.
sys.getCollection("RtEntity_SystemTenant").insertOne(
    { _id: ObjectId("640000000000000000000004"), ckTypeId: "System/Tenant", attributes: { tenantId: "attr", databaseName: "attr" } });
db.getSiblingDB("attr").getCollection("RtAssociation").insertMany([
    a("650000000000000000001e01", "660000000000000000000011", { attributes: null }),
    a("660000000000000000001e02", "660000000000000000000011", { attributes: {} }),
    a("650000000000000000001201", "660000000000000000000014", { attributes: null }),
    a("660000000000000000001202", "660000000000000000000014", { attributes: {} }),
    a("670000000000000000001203", "660000000000000000000014", { attributes: {} }),
    a("650000000000000000001f01", "660000000000000000000012", { attributes: {} }),
    a("660000000000000000001f02", "660000000000000000000012", { attributes: { a: 1 } })]);
JS

# kubectl shim: "get pods" names the container's pod, "exec -i <pod> -c <c> -- sh -c <runner>" runs the scripts' real
# in-pod runner in the container. Nothing else is supported.
mkdir -p "$TMP/bin"
cat >"$TMP/bin/kubectl" <<SHIM
#!/usr/bin/env bash
case " \$* " in
    *" get pods "*) echo "pod/octo-mongodb-0" ;;
    *" exec "*) while [ "\$#" -gt 0 ] && [ "\$1" != "--" ]; do shift; done; shift
                [ "\$1" = sh ] && [ "\$2" = -c ] || exit 7
                exec docker exec -i "$E2E_CONTAINER" sh -c "\$3" ;;
    *) echo "kubectl shim: unsupported \$*" >&2; exit 7 ;;
esac
SHIM
chmod +x "$TMP/bin/kubectl"
run() { local s="$1"; shift; set +e; PATH="$TMP/bin:$PATH" bash "$SRC/$s.sh" --context e2e --password-file "$TMP/pw" "$@" >"$TMP/out" 2>"$TMP/err"; RC=$?; set -e; }
ids() { # ids <db> <target hex>: _ids of the associations to that target, sorted, comma separated
    msh <<JS | tr -d '\r'
const c = connect("mongodb://localhost:27017/admin?directConnection=true").getSiblingDB("$1").getCollection("RtAssociation");
print(c.find({ targetRtId: ObjectId("$2") }, { _id: 1 }).sort({ _id: 1 }).toArray().map(d => d._id.toHexString()).join(","));
JS
}
export -f ids msh; export E2E_CONTAINER MSYS_NO_PATHCONV

run identity-association-duplicate-check
cp "$TMP/out" "$TMP/check.tsv"
check "check (all tenants): exit 2, three groups" bash -c '[ "$1" -eq 2 ] && [ "$(grep -c "^acme	" "$2")" -eq 3 ]' _ "$RC" "$TMP/check.tsv"
check "check: group A oldest first with ObjectId creation times, identical" \
    grep -q -x -F "$(printf 'acme\tSystem.Identity/AssignedRole\t660000000000000000000040\t660000000000000000000001\t2\t650000000000000000000a01,660000000000000000000a02\t2023-09-12T06:06:56.000Z,2024-03-24T10:27:12.000Z\tyes')" "$TMP/check.tsv"
check "check: group C reported as differing in rtState" grep -q -E "$(printf '\t650000000000000000000c01,660000000000000000000c02\t.*\tno:rtState$')" "$TMP/check.tsv"
check "check: real replica set, secondaryPreferred" grep -q 'replicaSet=rs0 members=1, readPreference=secondaryPreferred' "$TMP/err"
check "check: real connectionStatus, admin user -> write-privilege warning" grep -q 'WARNING: MongoDB user .* has write privileges (roles .*root@admin' "$TMP/err"
check "check: password never in the output" bash -c '! grep -q -F -f "$1" "$2" "$3"' _ "$TMP/pw" "$TMP/out" "$TMP/err"

grep -v -F "$(printf '\tno:')" "$TMP/check.tsv" >"$TMP/ab.tsv"
mkdir -p "$TMP/bk"
run identity-association-duplicate-cleanup --tenant acme --input "$TMP/ab.tsv" --backup-dir "$TMP/bk"
check "cleanup dry run: exit 0, 3 to delete, nothing deleted, no backup" \
    bash -c '[ "$1" -eq 0 ] && [ "$(grep -c "^DELETE	" "$2")" -eq 3 ] && [ -z "$(ls "$3")" ] && [ "$(ids acme 660000000000000000000002)" = 650000000000000000000b01,660000000000000000000b02,670000000000000000000b03 ]' \
    _ "$RC" "$TMP/out" "$TMP/bk"
run identity-association-duplicate-cleanup --tenant acme --input "$TMP/check.tsv" --backup-dir "$TMP/bk" --apply
check "cleanup refuses differing copies (exit 3), nothing deleted" \
    bash -c '[ "$1" -eq 3 ] && [ "$(ids acme 660000000000000000000003)" = 650000000000000000000c01,660000000000000000000c02 ] && [ "$(ids acme 660000000000000000000001)" = 650000000000000000000a01,660000000000000000000a02 ]' _ "$RC"
run identity-association-duplicate-cleanup --tenant clean --input "$TMP/ab.tsv" --backup-dir "$TMP/bk" --apply
check "cleanup refuses the wrong tenant (exit 3)" test "$RC" -eq 3

run identity-association-duplicate-cleanup --tenant acme --input "$TMP/ab.tsv" --backup-dir "$TMP/bk" --apply
BACKUP="$(ls "$TMP"/bk/*.jsonl 2>/dev/null | head -1)"
check "cleanup apply: exit 0, 3 deleted, re-check 1 remaining + kept present per group" \
    bash -c '[ "$1" -eq 0 ] && [ "$(grep -c "^DELETED	" "$2")" -eq 3 ] && [ "$(grep -c "^RECHECK	.*	1	yes$" "$2")" -eq 2 ]' _ "$RC" "$TMP/out"
check "cleanup apply: database holds only the oldest copies; C and the single association untouched" \
    bash -c '[ "$(ids acme 660000000000000000000001)" = 650000000000000000000a01 ] && [ "$(ids acme 660000000000000000000002)" = 650000000000000000000b01 ] && [ "$(ids acme 660000000000000000000003)" = 650000000000000000000c01,660000000000000000000c02 ] && [ "$(ids acme 660000000000000000000004)" = 650000000000000000000d01 ] && [ "$(ids octosystem 660000000000000000000001)" = 650000000000000000000e01 ]'
check "backup: 3 canonical EJSON documents of the deleted ids" \
    bash -c '[ "$(wc -l <"$1")" -eq 3 ] && grep -q "{\"_id\":{\"\$oid\":\"660000000000000000000a02\"}" "$1" && grep -q "\"originRtId\":{\"\$oid\":\"660000000000000000000040\"}" "$1" && grep -q "\"targetCkAttributeIds\":\[\"System/Name\"\]" "$1"' _ "$BACKUP"

# Restore one document from the backup and compare it field by field with the kept copy of its group (BSON round trip).
docker exec -i "$E2E_CONTAINER" sh -c 'cat >/tmp/backup.jsonl' <"$BACKUP"
RESTORED="$(msh <<'JS' | tr -d '\r'
const c = connect("mongodb://localhost:27017/admin?directConnection=true").getSiblingDB("acme").getCollection("RtAssociation");
const line = require("fs").readFileSync("/tmp/backup.jsonl", "utf8").split("\n").find(l => l.includes("660000000000000000000a02"));
c.insertOne(EJSON.parse(line));
const restored = c.findOne({ _id: ObjectId("660000000000000000000a02") }), kept = c.findOne({ _id: ObjectId("650000000000000000000a01") });
delete restored._id; delete kept._id;
print(EJSON.stringify(restored, { relaxed: false }) === EJSON.stringify(kept, { relaxed: false }) ? "same" : "differs");
JS
)"
check "backup restores the document with the same BSON types (restore path of the runbook)" test "$RESTORED" = same

KEEP_INPUT="$TMP/ab.tsv"
run identity-association-duplicate-cleanup --tenant acme --input "$KEEP_INPUT" --backup-dir "$TMP/bk" --apply
check "same input again: refused (stale), nothing deleted" \
    bash -c '[ "$1" -eq 3 ] && [ "$(ids acme 660000000000000000000002)" = 650000000000000000000b01 ] && [ "$(ids acme 660000000000000000000001)" = 650000000000000000000a01,660000000000000000000a02 ]' _ "$RC"

run identity-association-duplicate-check --read-primary acme
check "check --read-primary after cleanup: primary read; only the restored A and the differing C are left (exit 2, 2 groups)" \
    bash -c '[ "$1" -eq 2 ] && [ "$(grep -c "^acme	" "$2")" -eq 2 ] && ! grep -q 660000000000000000000002 "$2" && grep -q "readPreference=primary$" "$3"' _ "$RC" "$TMP/out" "$TMP/err"
run identity-association-duplicate-check clean octosystem
check "check of the clean tenants: exit 0" test "$RC" -eq 0

# --attributes-null-equals-empty on a real server (AB#9803): BSON null vs an empty embedded document.
run identity-association-duplicate-check attr
cp "$TMP/out" "$TMP/attr.tsv"
check "attr: check reports the three groups as differing in attributes" \
    bash -c '[ "$1" -eq 2 ] && [ "$(grep -c "	no:attributes$" "$2")" -eq 3 ]' _ "$RC" "$TMP/attr.tsv"
grep -v -F 660000000000000000000012 "$TMP/attr.tsv" >"$TMP/attr-ok.tsv"
grep -F 660000000000000000000012 "$TMP/attr.tsv" >"$TMP/attr-f.tsv"
run identity-association-duplicate-cleanup --tenant attr --input "$TMP/attr-ok.tsv" --backup-dir "$TMP/bk" --apply
check "attr: null vs {} without the option -> refused (exit 3), nothing deleted" \
    bash -c '[ "$1" -eq 3 ] && [ "$(ids attr 660000000000000000000011)" = 650000000000000000001e01,660000000000000000001e02 ]' _ "$RC"
run identity-association-duplicate-cleanup --tenant attr --input "$TMP/attr-f.tsv" --backup-dir "$TMP/bk" --apply --attributes-null-equals-empty
check "attr: {} vs {a:1} with the option -> refused (exit 3), nothing deleted" \
    bash -c '[ "$1" -eq 3 ] && [ "$(ids attr 660000000000000000000012)" = 650000000000000000001f01,660000000000000000001f02 ]' _ "$RC"
run identity-association-duplicate-cleanup --tenant attr --input "$TMP/attr-ok.tsv" --backup-dir "$TMP/bk" --attributes-null-equals-empty
check "attr: dry run with the option keeps the {} copies, reason null-equals-empty" \
    bash -c '[ "$1" -eq 0 ] && grep -q "^KEEP	.*	660000000000000000001e02	.*	null-equals-empty$" "$2" && grep -q "^KEEP	.*	660000000000000000001202	.*	null-equals-empty$" "$2" && [ "$(grep -c "^DELETE	" "$2")" -eq 3 ]' _ "$RC" "$TMP/out"
rm -f "$TMP"/bk/*
run identity-association-duplicate-cleanup --tenant attr --input "$TMP/attr-ok.tsv" --backup-dir "$TMP/bk" --apply --attributes-null-equals-empty
check "attr: apply keeps the {} copy (null vs {}) and the oldest {} copy (null/{}/{}), re-check clean" \
    bash -c '[ "$1" -eq 0 ] && [ "$(ids attr 660000000000000000000011)" = 660000000000000000001e02 ] && [ "$(ids attr 660000000000000000000014)" = 660000000000000000001202 ] && [ "$(grep -c "^RECHECK	.*	1	yes$" "$2")" -eq 2 ]' _ "$RC" "$TMP/out"
check "attr: the kept copies really hold attributes {} (BSON), backup holds the null copies with attributes null" \
    bash -c '[ "$(msh <<JS | tr -d "\r"
const c = connect("mongodb://localhost:27017/admin?directConnection=true").getSiblingDB("attr").getCollection("RtAssociation");
print(c.countDocuments({ _id: { \$in: [ObjectId("660000000000000000001e02"), ObjectId("660000000000000000001202")] }, attributes: {} }));
JS
)" = 2 ] && [ "$(grep -c "\"attributes\":null" "$(ls "$1"/*.jsonl | head -1)")" -eq 2 ]' _ "$TMP/bk"
run identity-association-duplicate-check --read-primary attr
check "attr: check after cleanup: only the {} vs {a:1} group is left" \
    bash -c '[ "$1" -eq 2 ] && [ "$(grep -c "^attr	" "$2")" -eq 1 ] && grep -q 660000000000000000000012 "$2"' _ "$RC" "$TMP/out"

echo "$PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]
