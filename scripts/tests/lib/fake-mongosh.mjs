// fake-mongosh.mjs -- stands in for "mongosh --quiet --nodb <file>.js" in the tests of the association duplicate scripts.
//
// Runs the real JavaScript (prelude + PARAMS + script, exactly as the shell script sends it) in a vm against an
// in-memory MongoDB that is loaded from and saved to the JSON file $FAKE_DB ({ db: { collection: [docs] } }, ObjectIds
// as {"$oid": hex}). The first stdin line must be the password ($FAKE_PW); the script reads it through
// require("fs").readFileSync(0), the only module the sandbox offers.
//
// The mock offers only the operations the scripts may use; any other member access throws, so a write call that is
// not expected fails the test. Every operation is appended to $FAKE_OPS (one line each) so tests can assert maxTimeMS,
// allowDiskUse, read preference and the absence of writes.
// Fault injection: FAKE_AGG_ERROR=<db> (aggregate throws in that db), FAKE_VANISH=<hex> (that document disappears
// right before the first check of its existence by _id), FAKE_APPLY_INSERT=<json doc> (inserted before an apply run),
// FAKE_APPLY_MUTATE=<json { db, target, set, id? }> (fields set on every copy, or only on the copy with _id id, before an
// apply run), FAKE_REVOKE=<hex>@<hex>
// (the first document is deleted right before the deleteOne of the second), FAKE_WC_TIMEOUT=1 (deleteOne applies, then throws a
// write concern timeout), FAKE_CORRUPT_BACKUP=1
// (EJSON.stringify returns a broken document), FAKE_PRIVS=write (connectionStatus reports a user with write rights).
import { readFileSync, writeFileSync, appendFileSync } from "node:fs";
import vm from "node:vm";

const [, , scriptFile] = process.argv;
const stdin = readFileSync(0, "utf8");
if (stdin.split("\n")[0] !== process.env.FAKE_PW) { console.error("password not on stdin"); process.exit(8); }
const code = readFileSync(scriptFile, "utf8");
const opsFile = process.env.FAKE_OPS;
const op = s => appendFileSync(opsFile, s + "\n");

function ObjectId(h) {
    if (!(this instanceof ObjectId)) return new ObjectId(h);
    if (!/^[0-9a-fA-F]{24}$/.test(String(h))) throw new Error("invalid ObjectId " + h);
    this.h = String(h).toLowerCase();
}
ObjectId.prototype.toHexString = function () { return this.h; };
ObjectId.prototype.toString = function () { return this.h; };
ObjectId.prototype.getTimestamp = function () { return new Date(parseInt(this.h.slice(0, 8), 16) * 1000); };
ObjectId.prototype.toJSON = function () { return { $oid: this.h }; };

const revive = v => {
    if (Array.isArray(v)) return v.map(revive);
    if (v && typeof v === "object") {
        const keys = Object.keys(v);
        if (keys.length === 1 && keys[0] === "$oid") return new ObjectId(v.$oid);
        return Object.fromEntries(keys.map(k => [k, revive(v[k])]));
    }
    return v;
};
const data = revive(JSON.parse(readFileSync(process.env.FAKE_DB, "utf8")));
let dirty = false;
if (process.env.FAKE_APPLY_INSERT && code.includes('"mode":"apply"')) {
    const doc = revive(JSON.parse(process.env.FAKE_APPLY_INSERT));
    data[doc.__db].RtAssociation.push(Object.fromEntries(Object.entries(doc).filter(([k]) => k !== "__db")));
    dirty = true;
}
if (process.env.FAKE_APPLY_MUTATE && code.includes('"mode":"apply"')) {
    // { db, target, set, id? }: sets fields on every association to that target (all copies alike, so they stay
    // identical), or with id only on that one copy.
    const m = JSON.parse(process.env.FAKE_APPLY_MUTATE);
    data[m.db].RtAssociation.filter(d => d.targetRtId.h === m.target && (!m.id || d._id.h === m.id))
        .forEach(d => Object.assign(d, m.set));
    dirty = true;
}

const norm = v => v instanceof ObjectId ? "oid:" + v.h : JSON.stringify(v);
const getPath = (doc, path) => path.split(".").reduce((v, k) => (v == null ? undefined : v[k]), doc);
const matches = (doc, filter) => Object.entries(filter).every(([path, cond]) => norm(getPath(doc, path)) === norm(cond));
const strict = (name, obj) => new Proxy(obj, {
    get(target, prop) {
        if (typeof prop === "symbol" || prop in target) return target[prop];
        throw new Error(`${name}.${String(prop)} is not an operation the mock allows`);
    }
});
const needTime = (what, o) => { if (!o || !(o.maxTimeMS > 0)) throw new Error(what + " without maxTimeMS"); };
let vanished = false, revoked = false;

function collection(dbName, name) {
    const docs = () => ((data[dbName] = data[dbName] || {})[name] = data[dbName][name] || []);
    const cursor = (label, list) => {
        let time = 0;
        const c = strict("cursor", {
            sort(spec) {
                if (JSON.stringify(spec) !== '{"_id":1}') throw new Error("unexpected sort " + JSON.stringify(spec));
                list = list.slice().sort((a, b) => a._id.h < b._id.h ? -1 : 1); return c;
            },
            maxTimeMS(n) { time = n; return c; },
            toArray() { needTime(label, { maxTimeMS: time }); op(`${label} maxTimeMS=${time}`); return list.slice(); }
        });
        return c;
    };
    return strict("collection", {
        find(filter, proj) {
            return cursor(`find ${dbName}.${name} proj=${proj ? "yes" : "no"}`, docs().filter(d => matches(d, filter)));
        },
        countDocuments(filter, o) {
            needTime("countDocuments", o);
            const v = process.env.FAKE_VANISH;
            if (v && !vanished && filter._id && filter._id.h === v) {
                data[dbName][name] = docs().filter(d => d._id.h !== v); vanished = true; dirty = true;
            }
            op(`countDocuments ${dbName}.${name} maxTimeMS=${o.maxTimeMS}`);
            return docs().filter(d => matches(d, filter)).length;
        },
        estimatedDocumentCount(o) { needTime("estimatedDocumentCount", o); op(`estimatedDocumentCount ${dbName}.${name}`); return docs().length; },
        aggregate(pipeline, o) {
            op(`aggregate ${dbName}.${name} maxTimeMS=${o && o.maxTimeMS} allowDiskUse=${o && o.allowDiskUse} stages=${pipeline.map(s => Object.keys(s)[0]).join(",")}`);
            if (process.env.FAKE_AGG_ERROR === dbName) { const e = new Error("Exceeded memory limit for $group"); e.codeName = "QueryExceededMemoryLimitNoDiskUseAllowed"; throw e; }
            let rows = docs();
            for (const stage of pipeline) {
                const [kind, spec] = Object.entries(stage)[0];
                if (kind === "$group") {
                    const groups = new Map();
                    for (const d of rows) {
                        const id = Object.fromEntries(Object.entries(spec._id).map(([k, ref]) => [k, getPath(d, ref.slice(1))]));
                        const key = JSON.stringify(id);
                        if (!groups.has(key)) groups.set(key, { _id: id, count: 0 });
                        groups.get(key).count++;
                    }
                    rows = Array.from(groups.values());
                } else if (kind === "$match") {
                    rows = rows.filter(r => r.count > spec.count.$gt);
                } else if (kind === "$sort") {
                    rows = rows.slice().sort((a, b) => b.count - a.count || (JSON.stringify(a._id) < JSON.stringify(b._id) ? -1 : 1));
                } else if (kind === "$limit") {
                    rows = rows.slice(0, spec);
                } else throw new Error("stage not supported by the mock: " + kind);
            }
            return strict("aggCursor", { toArray: () => rows });
        },
        deleteOne(filter, o) {
            op(`deleteOne ${dbName}.${name} filter=${Object.keys(filter).join(",")} w=${o && o.writeConcern && o.writeConcern.w} wtimeout=${o && o.writeConcern && o.writeConcern.wtimeout}`);
            const [r, at] = (process.env.FAKE_REVOKE || "@").split("@");   // a concurrent revoke deletes r first
            if (r && !revoked && filter._id && filter._id.h === at) { data[dbName][name] = docs().filter(d => d._id.h !== r); revoked = true; dirty = true; }
            const i = docs().findIndex(d => matches(d, filter));
            if (i < 0) return { acknowledged: true, deletedCount: 0 };
            docs().splice(i, 1); dirty = true;
            if (process.env.FAKE_WC_TIMEOUT) {                 // applied on the primary, majority not acknowledged in time
                const e = new Error("waiting for replication timed out"); e.codeName = "WriteConcernTimeout"; throw e;
            }
            return { acknowledged: true, deletedCount: 1 };
        }
    });
}
const mongo = strict("mongo", { getDBNames: () => Object.keys(data) });
// connectionStatus only (the prelude's privilege report): FAKE_PRIVS=write gives the user insert/remove rights, the
// default is a read-only user.
const connectionStatus = cmd => {
    if (!cmd || cmd.connectionStatus !== 1 || cmd.showPrivileges !== true) throw new Error("runCommand: only connectionStatus with showPrivileges");
    op("privileges connectionStatus showPrivileges");
    const write = process.env.FAKE_PRIVS === "write";
    return { ok: 1, authInfo: {
        authenticatedUserRoles: [{ role: write ? "root" : "readAnyDatabase", db: "admin" }],
        authenticatedUserPrivileges: [{ resource: { db: "", collection: "" }, actions: write ? ["find", "insert", "remove"] : ["find", "listCollections"] }]
    } };
};
const database = name => strict("db", {
    runCommand: connectionStatus,
    getCollection: c => collection(name, c),
    getCollectionNames: () => Object.keys(data[name] || {}),
    getMongo: () => mongo
});
const conn = strict("conn", {
    getSiblingDB: database,
    getMongo: () => mongo,
    hello: () => ({ setName: "rs0", hosts: ["m0:27017", "m1:27017", "m2:27017"] })
});
const EJSON = {
    serialize: v => JSON.parse(JSON.stringify(v)),
    stringify: v => process.env.FAKE_CORRUPT_BACKUP ? '{"_id":{"$oid":"broken"}}' : JSON.stringify(v)
};
const sandbox = {
    print: s => process.stdout.write(String(s) + "\n"),
    connect: url => { op("connect " + url.replace(/\/\/[^@]*@/, "//***@")); return conn; },
    require: m => { if (m !== "fs") throw new Error("require " + m); return { readFileSync: () => stdin }; },
    ObjectId, EJSON, Buffer
};
try {
    vm.runInNewContext(code, sandbox, { filename: "run.js" });
} catch (e) {
    console.error(e && e.stack || e);
    if (dirty) writeFileSync(process.env.FAKE_DB, JSON.stringify(data));
    process.exit(1);
}
if (dirty) writeFileSync(process.env.FAKE_DB, JSON.stringify(data));
