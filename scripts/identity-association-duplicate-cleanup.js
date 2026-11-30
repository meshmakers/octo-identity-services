// identity-association-duplicate-cleanup.js -- deletes the extra copies of duplicate associations in ONE tenant.
//
// Run by identity-association-duplicate-cleanup.sh inside mongosh, twice: mode "plan" (reads only, prints the plan and
// the full documents to back up) and, with --apply, mode "apply" (checks everything again, then deletes). Expects the
// globals `conn` (readPreference=primary, writeConcern majority) and `PARAMS`:
//   { systemDb, tenant, mode: "plan"|"apply", maxTimeMs, maxDelete, attrNullEqualsEmpty: true|false,
//     groups: [{ o: originHex, r: roleId, t: targetHex, ids: [hex, ...] }],   (from the check's output)
//     expectBackup: [base64, ...] }   (apply: every line of the local backup file, base64 of its canonical EJSON)
//
// Invariant: in the database of PARAMS.tenant, collection RtAssociation, it deletes a document only when
//   (1) its _id is in the input group and the group's documents in the database are exactly the input _ids (no copy
//       appeared or disappeared since the check),
//   (2) the group still has at least two documents, all equal in every field but _id -- or, only with
//       attrNullEqualsEmpty (--attributes-null-equals-empty), equal in every field but _id and `attributes`, where
//       every copy has the field `attributes` and it is either null or an empty object (no keys), both occur, and
//       nothing else differs (rule "null-equals-empty"; a non-empty `attributes`, a missing field or any other
//       difference still refuses),
//   (3) it is not the document the group keeps, and the kept document exists right before the delete: the oldest
//       document of the group (smallest ObjectId) when all copies are identical, the oldest copy with
//       `attributes: {}` (the current format) under rule "null-equals-empty",
//   (4) apply only: it is in the backup the shell script wrote and read back, byte for byte (canonical EJSON), and
//       the documents to delete are exactly the documents of the backup.
// One violated condition anywhere refuses the whole run before the first delete. The delete filter names the _id and
// the group's origin, role and target, so it cannot hit another document. It never touches another collection or
// database. The only write call is the one delete call below; the shell script's guard refuses every other one.
//
// Output: "KEEP|DELETE<TAB>group<TAB>id<TAB>since<TAB>reason" per document (reason "identical" or
// "null-equals-empty"), "BACKUP<TAB>id<TAB><canonical EJSON>" per document
// to delete (plan), "REFUSE<TAB>reason" (nothing deleted), "DELETED<TAB>id", "ABORT<TAB>reason" (apply stopped after
// some deletes), "RECHECK<TAB>group<TAB>remaining<TAB>kept present", then "END".

const clean = s => String(s).split(/[\t\r\n]/).join(" ");
const out = (tag, cols) => print(tag + "\t" + cols.map(clean).join("\t"));
const hex = id => String(id).toLowerCase();
const bornAt = id => (id && typeof id.getTimestamp === "function") ? id.getTimestamp().toISOString() : "-";
const opts = { maxTimeMS: PARAMS.maxTimeMs };
const refusals = [];
const refuse = reason => refusals.push(reason);

const canon = v => canonJson(EJSON.serialize({ v: v }, { relaxed: false }).v);
const canonJson = v => {
    if (v === null || v === undefined || typeof v !== "object") return JSON.stringify(v === undefined ? null : v);
    if (Array.isArray(v)) return "[" + v.map(canonJson).join(",") + "]";
    return "{" + Object.entries(v).sort((a, b) => a.slice(0, 1).pop() < b.slice(0, 1).pop() ? -1 : 1)
        .map(([k, x]) => JSON.stringify(k) + ":" + canonJson(x)).join(",") + "}";
};
const withoutId = d => canon(Object.fromEntries(Object.entries(d).filter(([k]) => k !== "_id")));
const withoutIdAndAttributes = d => canon(Object.fromEntries(Object.entries(d).filter(([k]) => k !== "_id" && k !== "attributes")));
// `attributes` of a copy as "null" or "empty" (field present, value null or an object without keys), else "other".
// canon() keeps BSON types apart: a Date, ObjectId or array never serializes to "{}".
const attributesKind = d => {
    if (Object.keys(d).indexOf("attributes") < 0) return "other";
    const c = canon(d.attributes);
    return c === "null" ? "null" : c === "{}" ? "empty" : "other";
};
const sameSet = (a, b) => a.length === b.length && a.every(x => b.indexOf(x) >= 0) && b.every(x => a.indexOf(x) >= 0);

// The tenant's database: the system tenant itself or its entry in the system database. Never a guess.
const systemDb = conn.getSiblingDB(PARAMS.systemDb);
let dbName = null;
if (PARAMS.tenant === PARAMS.systemDb) {
    dbName = PARAMS.systemDb;
} else {
    const entries = systemDb.getCollection("RtEntity_SystemTenant")
        .find({ "attributes.tenantId": PARAMS.tenant }, { "attributes.tenantId": 1, "attributes.databaseName": 1 })
        .maxTimeMS(PARAMS.maxTimeMs)
        .toArray();
    if (entries.length !== 1) refuse("tenant " + PARAMS.tenant + " has " + entries.length + " entries in " + PARAMS.systemDb + ".RtEntity_SystemTenant");
    else dbName = entries.slice(0, 1).pop().attributes.databaseName || PARAMS.tenant;
}
if (dbName && conn.getMongo().getDBNames().indexOf(dbName) < 0) {
    refuse("database " + dbName + " of tenant " + PARAMS.tenant + " does not exist");
    dbName = null;
}
const associations = dbName ? conn.getSiblingDB(dbName).getCollection("RtAssociation") : null;
const keyOf = g => ({ originRtId: ObjectId(g.o), associationRoleId: g.r, targetRtId: ObjectId(g.t) });
const label = g => g.o + " -" + g.r + "-> " + g.t;

const plan = [];
if (PARAMS.mode !== "plan" && PARAMS.mode !== "apply") refuse("unknown mode " + PARAMS.mode);
if (!PARAMS.groups.length) refuse("no group given");
if (associations) {
    for (const g of PARAMS.groups) {
        const docs = associations.find(keyOf(g)).sort({ _id: 1 }).maxTimeMS(PARAMS.maxTimeMs).toArray();
        const ids = docs.map(d => hex(d._id));
        if (docs.length < 2) { refuse(label(g) + ": no longer duplicate (" + docs.length + " document(s))"); continue; }
        if (!sameSet(ids, g.ids)) { refuse(label(g) + ": stale input, database has " + ids.join(",") + ", input " + g.ids.join(",")); continue; }
        const first = withoutId(docs.slice(0, 1).pop());
        if (docs.every(d => withoutId(d) === first)) {
            plan.push({ g: g, keep: docs.slice(0, 1).pop(), extra: docs.slice(1), reason: "identical" });
            continue;
        }
        // Opt-in rule: copies that differ only in attributes null vs {} are the same association (the reader returns
        // an empty dictionary for null); keep the oldest {} copy, the format every write since 2026-09-08 stores.
        if (PARAMS.attrNullEqualsEmpty === true) {
            const rest = withoutIdAndAttributes(docs.slice(0, 1).pop());
            const kinds = docs.map(attributesKind);
            if (docs.every(d => withoutIdAndAttributes(d) === rest) && kinds.every(k => k === "null" || k === "empty") &&
                kinds.indexOf("null") >= 0 && kinds.indexOf("empty") >= 0) {
                const keep = docs.slice(kinds.indexOf("empty")).shift();
                plan.push({ g: g, keep: keep, extra: docs.filter(d => d !== keep), reason: "null-equals-empty" });
                continue;
            }
            refuse(label(g) + ": copies differ in more than _id and attributes null/{}");
            continue;
        }
        refuse(label(g) + ": copies differ in more than _id");
    }
}
const toDelete = [];
plan.forEach(p => p.extra.forEach(d => toDelete.push(hex(d._id))));
if (toDelete.length > PARAMS.maxDelete) refuse(toDelete.length + " documents to delete, more than --max-delete " + PARAMS.maxDelete);
// Apply: the documents to delete must be exactly the backed-up ones, in content too (a change between plan and apply
// would otherwise leave an older version in the backup).
if (PARAMS.mode === "apply" && !refusals.length) {
    const backup = PARAMS.expectBackup.map(b => Buffer.from(b, "base64").toString("utf8"));
    const current = [];
    plan.forEach(p => p.extra.forEach(d => current.push(EJSON.stringify(d, { relaxed: false }))));
    if (!sameSet(current, backup)) {
        refuse("the documents to delete (" + toDelete.join(",") + ") are not exactly the backed-up ones (" +
            backup.length + " in the backup)");
    }
}

if (refusals.length) {
    refusals.forEach(r => out("REFUSE", [r]));
} else {
    out("DB", [PARAMS.tenant, dbName]);
    for (const p of plan) {
        out("KEEP", [label(p.g), hex(p.keep._id), bornAt(p.keep._id), p.reason]);
        p.extra.forEach(d => out("DELETE", [label(p.g), hex(d._id), bornAt(d._id), p.reason]));
    }
    if (PARAMS.mode === "plan") {
        plan.forEach(p => p.extra.forEach(d => out("BACKUP", [hex(d._id), EJSON.stringify(d, { relaxed: false })])));
    } else if (PARAMS.mode === "apply") {
        let aborted = false;
        for (const p of plan) {
            for (const d of p.extra) {
                if (aborted) break;
                if (associations.countDocuments({ _id: p.keep._id }, opts) !== 1) {
                    out("ABORT", [label(p.g) + ": kept document " + hex(p.keep._id) + " disappeared, stopping before " + hex(d._id)]);
                    aborted = true;
                    break;
                }
                const res = associations.deleteOne(Object.assign({ _id: d._id }, keyOf(p.g)), { writeConcern: { w: "majority", wtimeout: 30000 } });
                if (!res || res.deletedCount !== 1) {
                    out("ABORT", [label(p.g) + ": delete of " + hex(d._id) + " deleted " + (res ? res.deletedCount : "?") + " documents, stopping"]);
                    aborted = true;
                    break;
                }
                out("DELETED", [hex(d._id)]);
            }
        }
        for (const p of plan) {
            out("RECHECK", [label(p.g), associations.countDocuments(keyOf(p.g), opts),
                associations.countDocuments({ _id: p.keep._id }, opts) === 1 ? "yes" : "no"]);
        }
    }
}
print("END");
