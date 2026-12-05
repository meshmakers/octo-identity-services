// identity-tenantowners-excluded-roles-check.js -- READ-ONLY list of TenantOwners groups that carry AiBudgetAdmin or
// ClientProvisioning (AB#10572).
//
// Run by identity-tenantowners-excluded-roles-check.sh inside mongosh. Expects the globals `conn` (a connection opened
// with readPreference=secondaryPreferred) and `PARAMS` ({ systemDb, tenants: string[], maxTimeMs }).
// Uses read operations only: find() with a projection, toArray(), forEach(), getCollectionNames() and getDBNames().
// Every query carries maxTimeMS. The shell script refuses to run this file when it contains a write-capable call (see
// the guard there).
//
// Why: the old infrastructure migration 9→10 gave the group TenantOwners every role of the tenant; run by another
// identity replica after the System.Identity.Bootstrap apply, it added AiBudgetAdmin and ClientProvisioning, which the
// group never carries. The identity service's tenant setup clears these edges in child tenants (system tenant: report
// only). This list shows, before a release, which tenants are affected and which members would lose the roles.
//
// Output: "FOUND<TAB>tenant<TAB>group id<TAB>role<TAB>edge id<TAB>members" per AssignedRole edge from a TenantOwners
// group to an excluded role (members = number of GroupMember edges of the group, users, clients and mappings together),
// "NODB<TAB>tenant<TAB>database" for a tenant without database, "SUM<TAB>tenant<TAB>groups<TAB>edges" per tenant,
// then "END".

const EXCLUDED = ["AIBUDGETADMIN", "CLIENTPROVISIONING"];
const ASSIGNED_ROLE = "System.Identity/AssignedRole";
const GROUP_MEMBER = "System.Identity/GroupMember";
const TENANT_OWNERS_ID = "660000000000000000000040";

const clean = s => String(s).split(/[\t\r\n]/).join(" ");
const out = (tag, cols) => print(tag + "\t" + cols.map(clean).join("\t"));
const upper = s => (s === null || s === undefined) ? "" : String(s).trim().toUpperCase();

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

for (const t of selected) {
    if (!t.db || !existing.has(t.db)) {
        out("NODB", [t.tenantId, t.db || "unknown"]);
        continue;
    }
    const d = conn.getSiblingDB(t.db);
    const names = d.getCollectionNames();
    if (names.indexOf("RtEntity_SystemIdentityGroup") < 0 || names.indexOf("RtAssociation") < 0) {
        out("SUM", [t.tenantId, 0, 0]);
        continue;
    }

    // Excluded roles by name or normalized name (any rtId: a tenant from before the blueprint seed has others).
    const excludedRoles = new Map();
    d.getCollection("RtEntity_SystemIdentityRole")
        .find({}, { "attributes.name": 1, "attributes.normalizedName": 1 })
        .maxTimeMS(PARAMS.maxTimeMs)
        .forEach(r => {
            const name = upper(r.attributes && r.attributes.name);
            const normalized = upper(r.attributes && r.attributes.normalizedName);
            if (EXCLUDED.indexOf(name) >= 0 || EXCLUDED.indexOf(normalized) >= 0) {
                excludedRoles.set(String(r._id), (r.attributes && r.attributes.name) || normalized);
            }
        });

    // TenantOwners: the seeded group (660…40) or a group of that name (tenants from before the seed).
    const groups = d.getCollection("RtEntity_SystemIdentityGroup")
        .find({}, { "attributes.normalizedGroupName": 1 })
        .maxTimeMS(PARAMS.maxTimeMs)
        .toArray()
        .filter(g => String(g._id) === TENANT_OWNERS_ID || upper(g.attributes && g.attributes.normalizedGroupName) === "TENANTOWNERS")
        .map(g => g._id);

    let edges = 0;
    if (groups.length > 0 && excludedRoles.size > 0) {
        const members = new Map();
        d.getCollection("RtAssociation")
            .find({ originRtId: { $in: groups }, associationRoleId: GROUP_MEMBER, rtState: { $ne: 1 } }, { originRtId: 1 })
            .maxTimeMS(PARAMS.maxTimeMs)
            .forEach(a => members.set(String(a.originRtId), (members.get(String(a.originRtId)) || 0) + 1));
        d.getCollection("RtAssociation")
            .find({ originRtId: { $in: groups }, associationRoleId: ASSIGNED_ROLE, rtState: { $ne: 1 } },
                  { originRtId: 1, targetRtId: 1 })
            .maxTimeMS(PARAMS.maxTimeMs)
            .forEach(a => {
                const role = excludedRoles.get(String(a.targetRtId));
                if (role === undefined) return;
                edges++;
                out("FOUND", [t.tenantId, String(a.originRtId), role, String(a._id), members.get(String(a.originRtId)) || 0]);
            });
    }
    out("SUM", [t.tenantId, groups.length, edges]);
}
print("END");
