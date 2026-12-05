// Tests for identity-tenantowners-excluded-roles-check.js against an in-memory MongoDB mock (AB#10572).
// Run: node scripts/tests/identity-tenantowners-excluded-roles-check.test.mjs   (no dependencies)
//
// The mock exposes read methods only (find/maxTimeMS/toArray/forEach/getCollectionNames/getDBNames); any other member
// access fails the test, so a write call in the script cannot pass. find() must carry a projection and maxTimeMS.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const here = dirname(fileURLToPath(import.meta.url));
const CHECK = readFileSync(join(here, "..", "identity-tenantowners-excluded-roles-check.js"), "utf8");

const OWNERS = "660000000000000000000040";
const ASSIGNED = "System.Identity/AssignedRole";
const MEMBER = "System.Identity/GroupMember";
const role = (id, name) => ({ _id: id, attributes: { name, normalizedName: name.toUpperCase() } });

function makeData() {
    const seeded = () => ({
        RtEntity_SystemIdentityRole: [role("r1", "TenantManagement"), role("r63", "AiBudgetAdmin"),
            role("r64", "ClientProvisioning")],
        RtEntity_SystemIdentityGroup: [{ _id: OWNERS, attributes: { normalizedGroupName: "TENANTOWNERS" } },
            { _id: "g2", attributes: { normalizedGroupName: "OPERATORS" } }],
        RtAssociation: [{ _id: "e1", originRtId: OWNERS, associationRoleId: ASSIGNED, targetRtId: "r1" }]
    });
    const data = { octosystem: seeded(), clean: seeded(), tainted: seeded(), legacy: seeded() };
    data.octosystem.RtEntity_SystemTenant = [
        { _id: "t1", attributes: { tenantId: "clean", databaseName: "clean" } },
        { _id: "t2", attributes: { tenantId: "tainted" } },
        { _id: "t3", attributes: { tenantId: "legacy", databaseName: "legacy" } },
        { _id: "t4", attributes: { tenantId: "gone", databaseName: "gone" } }
    ];
    const t = data.tainted.RtAssociation;
    t.push({ _id: "e2", originRtId: OWNERS, associationRoleId: ASSIGNED, targetRtId: "r64" });
    t.push({ _id: "e3", originRtId: OWNERS, associationRoleId: ASSIGNED, targetRtId: "r63" });
    t.push({ _id: "e4", originRtId: OWNERS, associationRoleId: ASSIGNED, targetRtId: "r63", rtState: 1 }); // deleted
    t.push({ _id: "e5", originRtId: "g2", associationRoleId: ASSIGNED, targetRtId: "r64" }); // another group: not listed
    t.push({ _id: "m1", originRtId: OWNERS, associationRoleId: MEMBER, targetRtId: "u1" });
    t.push({ _id: "m2", originRtId: OWNERS, associationRoleId: MEMBER, targetRtId: "c1" });
    // A tenant from before the seed: TenantOwners with another rtId, the role with another rtId.
    const l = data.legacy;
    l.RtEntity_SystemIdentityGroup = [{ _id: "old-owners", attributes: { normalizedGroupName: "TENANTOWNERS" } }];
    l.RtEntity_SystemIdentityRole.push(role("old-cp", "clientprovisioning"));
    l.RtAssociation = [{ _id: "e6", originRtId: "old-owners", associationRoleId: ASSIGNED, targetRtId: "old-cp" }];
    return data;
}

const getPath = (doc, path) => path.split(".").reduce((v, k) => (v == null ? undefined : v[k]), doc);
const matches = (doc, filter) => Object.entries(filter).every(([path, cond]) => {
    const v = getPath(doc, path);
    if (cond && typeof cond === "object" && "$in" in cond) return cond.$in.includes(v);
    if (cond && typeof cond === "object" && "$ne" in cond) return v !== cond.$ne;
    return v === cond;
});
const project = (doc, proj) => {
    const out = { _id: doc._id };
    for (const path of Object.keys(proj)) {
        const v = getPath(doc, path);
        if (v === undefined || path === "_id") continue;
        const keys = path.split(".");
        let o = out;
        keys.slice(0, -1).forEach(k => { o = o[k] = o[k] || {}; });
        o[keys[keys.length - 1]] = v;
    }
    return out;
};
const strict = (name, obj) => new Proxy(obj, {
    get(target, prop) {
        if (typeof prop === "symbol" || prop in target) return target[prop];
        throw new Error(`${name}.${String(prop)} is not a read operation allowed by the mock`);
    }
});

function makeConn(data, log) {
    const cursor = (docs, label) => {
        let timed = false;
        const c = strict("cursor", {
            maxTimeMS: ms => { assert.ok(ms > 0); timed = true; return c; },
            toArray: () => { assert.ok(timed, `${label} without maxTimeMS`); return docs.slice(); },
            forEach: fn => { assert.ok(timed, `${label} without maxTimeMS`); docs.forEach(fn); }
        });
        return c;
    };
    const collection = (db, name) => strict("collection", {
        find(filter, proj) {
            assert.ok(proj && Object.keys(proj).length > 0, `find on ${db}.${name} without projection`);
            log.push(`${db}.${name}.find`);
            return cursor(((data[db] || {})[name] || []).filter(d => matches(d, filter)).map(d => project(d, proj)),
                `${db}.${name}.find`);
        }
    });
    const database = name => strict("db", {
        getCollection: c => collection(name, c),
        getCollectionNames: () => Object.keys(data[name] || {}),
        getMongo: () => mongo
    });
    const mongo = strict("mongo", { getDBNames: () => Object.keys(data) });
    return strict("conn", { getSiblingDB: database, getMongo: () => mongo });
}

function run(params, data = makeData()) {
    const lines = [], log = [];
    vm.runInNewContext(CHECK, { conn: makeConn(data, log), PARAMS: { maxTimeMs: 1000, ...params }, print: s => lines.push(String(s)) });
    return { lines, log };
}
const tagged = (lines, tag) => lines.filter(l => l.startsWith(tag + "\t")).map(l => l.slice(tag.length + 1));

let passed = 0;
const test = (name, fn) => { fn(); passed++; console.log(`ok - ${name}`); };

test("every tenant: only the live edges of TenantOwners to the two roles are listed, with the member count", () => {
    const { lines } = run({ systemDb: "octosystem", tenants: [] });
    assert.equal(lines[lines.length - 1], "END");
    assert.deepEqual(tagged(lines, "FOUND"), [
        "legacy\told-owners\tclientprovisioning\te6\t0",
        `tainted\t${OWNERS}\tClientProvisioning\te2\t2`,
        `tainted\t${OWNERS}\tAiBudgetAdmin\te3\t2`
    ]);
    assert.deepEqual(tagged(lines, "NODB"), ["gone\tgone"]);
    assert.ok(tagged(lines, "SUM").includes("clean\t1\t0"));
    assert.ok(tagged(lines, "SUM").includes("octosystem\t1\t0"));
});

test("selected tenants only, unknown tenant is NODB", () => {
    const { lines } = run({ systemDb: "octosystem", tenants: ["clean", "nope"] });
    assert.deepEqual(tagged(lines, "FOUND"), []);
    assert.deepEqual(tagged(lines, "NODB"), ["nope\tunknown"]);
});

test("a tenant without identity collections is an empty SUM", () => {
    const data = makeData();
    data.clean = { RtEntity_SystemIdentityRole: [] };
    const { lines } = run({ systemDb: "octosystem", tenants: ["clean"] }, data);
    assert.deepEqual(tagged(lines, "SUM"), ["clean\t0\t0"]);
});

console.log(`${passed} tests passed`);
