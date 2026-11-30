// identity-association-duplicate-check.js -- READ-ONLY count of duplicate associations per tenant database.
//
// Run by identity-association-duplicate-check.sh inside mongosh. Expects the globals `conn` (a connection opened with
// readPreference=secondaryPreferred) and `PARAMS` ({ systemDb, tenants: string[], maxTimeMs, maxGroups }).
// Uses read operations only: one aggregation per tenant (stages group, match, sort and limit; never an output stage),
// find() with a projection, estimatedDocumentCount(), toArray(), getCollectionNames() and getDBNames(). Every
// query and the aggregation carry maxTimeMS (the two metadata listings do not take it); the aggregation runs with disk use switched off. The shell script refuses to run this file
// when it contains a write-capable call or an aggregation operator outside its allow list (see the guard there).
//
// Why: concurrent tenant seed imports could write an association twice. Revoking deletes only one copy, so the
// other keeps the permission. This check groups ALL associations of a tenant by (originRtId, associationRoleId, targetRtId)
// and reports every group with more than one document, not only the seed associations.
//
// Output: "GROUP<TAB>tenant<TAB>role<TAB>origin<TAB>target<TAB>count<TAB>ids<TAB>since<TAB>identical" per duplicate
// group (ids oldest first, comma separated; since = the ObjectId creation time of each id, same order; identical =
// "yes" when the copies are equal in every mapped association field but _id, otherwise "no:<fields that differ>";
// the cleanup compares the full documents),
// "ERROR<TAB>tenant<TAB>message" when a tenant cannot be read completely, "LIMIT<TAB>tenant<TAB>maxGroups" when the
// tenant has more groups than reported, "NODB<TAB>tenant<TAB>database" for a tenant without database,
// "SUM<TAB>tenant<TAB>associations (estimated)<TAB>groups<TAB>extra copies" per tenant, then "END".

const clean = s => String(s).split(/[\t\r\n]/).join(" ");
const out = (tag, cols) => print(tag + "\t" + cols.map(clean).join("\t"));
const hex = id => String(id).toLowerCase();
const bornAt = id => (id && typeof id.getTimestamp === "function") ? id.getTimestamp().toISOString() : "-";
const opts = { maxTimeMS: PARAMS.maxTimeMs };

// Canonical text of a value: canonical Extended JSON (every BSON type keeps its type) with sorted keys, so two copies
// compare equal regardless of field order and never equal across types.
const canon = v => canonJson(EJSON.serialize({ v: v }, { relaxed: false }).v);
const canonJson = v => {
    if (v === null || v === undefined || typeof v !== "object") return JSON.stringify(v === undefined ? null : v);
    if (Array.isArray(v)) return "[" + v.map(canonJson).join(",") + "]";
    return "{" + Object.entries(v).sort((a, b) => a.slice(0, 1).pop() < b.slice(0, 1).pop() ? -1 : 1)
        .map(([k, x]) => JSON.stringify(k) + ":" + canonJson(x)).join(",") + "}";
};
// Fields (other than _id) whose value is not the same in every copy.
const differingFields = docs => {
    const maps = docs.map(d => new Map(Object.entries(d)));
    const fields = new Set();
    maps.forEach(m => m.forEach((v, k) => { if (k !== "_id") fields.add(k); }));
    const value = (m, f) => m.has(f) ? canon(m.get(f)) : "<absent>";
    const first = maps.slice(0, 1).pop();
    return Array.from(fields).sort().filter(f => maps.some(m => value(m, f) !== value(first, f)));
};

const systemDb = conn.getSiblingDB(PARAMS.systemDb);
const allTenants = [{ tenantId: PARAMS.systemDb, db: PARAMS.systemDb }].concat(
    systemDb.getCollection("RtEntity_SystemTenant")
        .find({}, { "attributes.tenantId": 1, "attributes.databaseName": 1 })
        .maxTimeMS(PARAMS.maxTimeMs)
        .toArray()
        .map(t => ({ tenantId: t.attributes.tenantId, db: t.attributes.databaseName || t.attributes.tenantId })));
const byId = new Map();
allTenants.forEach(t => byId.set(t.tenantId, t));
const selected = PARAMS.tenants.length
    ? PARAMS.tenants.map(id => byId.get(id) || { tenantId: id, db: null })
    : allTenants.slice().sort((a, b) => a.tenantId < b.tenantId ? -1 : a.tenantId > b.tenantId ? 1 : 0);
const existing = new Set(conn.getMongo().getDBNames());

// Groups with more than one document; one more than maxGroups is read to detect truncation.
const pipeline = [
    { $group: { _id: { o: "$originRtId", r: "$associationRoleId", t: "$targetRtId" }, count: { $sum: 1 } } },
    { $match: { count: { $gt: 1 } } },
    { $sort: { count: -1, "_id.r": 1, "_id.o": 1, "_id.t": 1 } },
    { $limit: PARAMS.maxGroups + 1 }
];
const projection = {
    _id: 1, originRtId: 1, originCkTypeId: 1, targetRtId: 1, targetCkTypeId: 1, associationRoleId: 1,
    targetCkAttributeIds: 1, rtState: 1, attributes: 1
};

for (const t of selected) {
    if (!t.db || !existing.has(t.db)) {
        out("NODB", [t.tenantId, t.db || "unknown"]);
        continue;
    }
    const d = conn.getSiblingDB(t.db);
    if (d.getCollectionNames().indexOf("RtAssociation") < 0) {
        out("SUM", [t.tenantId, 0, 0, 0]);
        continue;
    }
    const associations = d.getCollection("RtAssociation");
    try {
        const total = associations.estimatedDocumentCount(opts);
        const groups = associations.aggregate(pipeline, { maxTimeMS: PARAMS.maxTimeMs, allowDiskUse: false }).toArray();
        if (groups.length > PARAMS.maxGroups) out("LIMIT", [t.tenantId, PARAMS.maxGroups]);
        let extra = 0, reported = 0;
        for (const g of groups.slice(0, PARAMS.maxGroups)) {
            const docs = associations
                .find({ originRtId: g._id.o, associationRoleId: g._id.r, targetRtId: g._id.t }, projection)
                .sort({ _id: 1 })
                .maxTimeMS(PARAMS.maxTimeMs)
                .toArray();
            // Read again after the aggregation: a copy may have been deleted in between.
            if (docs.length < 2) continue;
            const diff = differingFields(docs);
            out("GROUP", [t.tenantId, g._id.r, hex(g._id.o), hex(g._id.t), docs.length,
                docs.map(x => hex(x._id)).join(","), docs.map(x => bornAt(x._id)).join(","),
                diff.length ? "no:" + diff.join("+") : "yes"]);
            extra += docs.length - 1;
            reported++;
        }
        out("SUM", [t.tenantId, total, reported, extra]);
    } catch (e) {
        out("ERROR", [t.tenantId, (e && (e.codeName || e.name)) + ": " + (e && e.message)]);
    }
}
print("END");
