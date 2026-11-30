# identity-mongo.sh -- shared MongoDB access for the identity data scripts (sourced, not executed).
#
# Used by identity-association-duplicate-check.sh and identity-association-duplicate-cleanup.sh. Runs a JavaScript
# file with mongosh inside the cluster's MongoDB pod (kubectl exec). The MongoDB password is read from the cluster
# secret (or from --password-file) into a shell variable and written only to kubectl's stdin -- never into argv, the
# environment or the output. The JavaScript (no secret) also travels on stdin; the in-pod runner keeps it in a private
# temporary file for the run and removes it afterwards.
#
# The caller sets the defaults below (or keeps them), parses its own options with mongo_take_opt, then calls
# mongo_setup and mongo_run_js. Requirements: bash >= 3.2, kubectl; in the pod: sh, mktemp, mongosh.

MONGO_CONTEXT=""
MONGO_KUBECONFIG=""
MONGO_NAMESPACE="mongodb"
MONGO_POD=""
MONGO_CONTAINER="mongod"
MONGO_SECRET="octo-mongodb-admin-octo-system-admin"
MONGO_PASSWORD_FILE=""
MONGO_USER="octo-system-admin"
MONGO_SYSTEM_DB="octosystem"
MONGO_PW=""
MONGO_WORK=""
MONGO_TAKEN=0
MONGO_NAME_RE='^[A-Za-z0-9_.-]+$'

mongo_die() { echo "ERROR: $*" >&2; exit 1; }

mongo_options_help() {
    cat <<'EOF'
  --context <ctx>         kube context of the cluster. Required.
  --kubeconfig <file>     kubeconfig to use (default: kubectl's default / $KUBECONFIG).
  --system-db <name>      System database (default: octosystem; a local lane stack uses its own).
  --namespace <ns>        Namespace of MongoDB (default: mongodb).
  --pod <name>            MongoDB pod to exec into (default: first pod octo-mongodb-<n>).
  --container <name>      Container of the pod that has mongosh (default: mongod).
  --secret <name>         Secret holding the admin password (default: octo-mongodb-admin-octo-system-admin, key password).
  --password-file <file>  Read the password from the first line of this file instead of the secret (local stacks).
  --mongo-user <user>     MongoDB user (default: octo-system-admin).
EOF
}

# mongo_take_opt "$@": consumes one connection option and its value. Sets MONGO_TAKEN to the number of arguments used
# (0 = not a connection option).
mongo_take_opt() {
    MONGO_TAKEN=0
    case "$1" in
        --context|--kubeconfig|--namespace|--pod|--container|--secret|--password-file|--mongo-user|--system-db)
            [ $# -ge 2 ] || mongo_die "$1 needs a value" ;;
        *) return 0 ;;
    esac
    case "$1" in
        --context) MONGO_CONTEXT="$2" ;;
        --kubeconfig) MONGO_KUBECONFIG="$2" ;;
        --namespace) MONGO_NAMESPACE="$2" ;;
        --pod) MONGO_POD="$2" ;;
        --container) MONGO_CONTAINER="$2" ;;
        --secret) MONGO_SECRET="$2" ;;
        --password-file) MONGO_PASSWORD_FILE="$2" ;;
        --mongo-user) MONGO_USER="$2" ;;
        --system-db) MONGO_SYSTEM_DB="$2" ;;
    esac
    MONGO_TAKEN=2
}

# mongo_validate: everything that can be refused about the connection, before the first kubectl call.
mongo_validate() {
    [ -n "$MONGO_CONTEXT" ] || mongo_die "--context is required"
    [[ "$MONGO_SYSTEM_DB" =~ $MONGO_NAME_RE ]] || mongo_die "invalid --system-db"
    [[ "$MONGO_USER" =~ $MONGO_NAME_RE ]] || mongo_die "invalid --mongo-user"
    command -v kubectl >/dev/null || mongo_die "kubectl is required"
}

# mongo_setup <work-dir-prefix>: work dir, pod lookup, password. Installs an EXIT trap that forgets the password and
# removes the work dir.
mongo_setup() {
    MONGO_KUBECTL=(kubectl --context "$MONGO_CONTEXT" -n "$MONGO_NAMESPACE")
    [ -n "$MONGO_KUBECONFIG" ] && MONGO_KUBECTL=(kubectl --kubeconfig "$MONGO_KUBECONFIG" --context "$MONGO_CONTEXT" -n "$MONGO_NAMESPACE")
    MONGO_WORK="$(mktemp -d "${TMPDIR:-/tmp}/$1.XXXXXX")"
    trap 'MONGO_PW=""; rm -rf "$MONGO_WORK"' EXIT
    if [ -z "$MONGO_POD" ]; then
        MONGO_POD="$("${MONGO_KUBECTL[@]}" get pods -o name 2>"$MONGO_WORK/kubectl.err" | sed -n 's#^pod/\(octo-mongodb-[0-9][0-9]*\)$#\1#p' | head -1 || true)"
        [ -n "$MONGO_POD" ] || { sed -n '1,3p' "$MONGO_WORK/kubectl.err" >&2; mongo_die "no octo-mongodb-<n> pod in namespace $MONGO_NAMESPACE (context $MONGO_CONTEXT)"; }
    fi
    if [ -n "$MONGO_PASSWORD_FILE" ]; then
        [ -r "$MONGO_PASSWORD_FILE" ] || mongo_die "cannot read --password-file"
        IFS= read -r MONGO_PW <"$MONGO_PASSWORD_FILE" || true
        MONGO_PW="${MONGO_PW%$'\r'}"
        [ -n "$MONGO_PW" ] || mongo_die "--password-file is empty"
    else
        MONGO_PW="$("${MONGO_KUBECTL[@]}" get secret "$MONGO_SECRET" -o jsonpath='{.data.password}' 2>"$MONGO_WORK/kubectl.err" | base64 -d 2>/dev/null || true)"
        [ -n "$MONGO_PW" ] || { sed -n '1,3p' "$MONGO_WORK/kubectl.err" >&2; mongo_die "cannot read the password from secret $MONGO_NAMESPACE/$MONGO_SECRET"; }
    fi
}

# mongo_run_js <read-preference-query> <params-js> <js-file> <out-file>: runs the JavaScript with a connection `conn`
# and `PARAMS` defined. The pod's own mongod is only the seed: hello() names the replica set and its members, and the
# script connects to the replica set with the given query string (e.g. readPreference=secondaryPreferred), so the read
# preference is honoured. A standalone server is used directly. Returns mongosh's exit code; stderr goes to
# $MONGO_WORK/mongosh.err with credentials stripped by mongo_show_error.
mongo_run_js() {
    local query="$1" params="$2" js="$3" out="$4" prelude remote rc
    read -r -d '' prelude <<'JS' || true
const mongoAuth = "mongodb://" + encodeURIComponent(MONGO_USER) + ":" +
    encodeURIComponent(require("fs").readFileSync(0, "utf8").split("\n")[0]) + "@";
const seedConn = connect(mongoAuth + "localhost:27017/admin?authSource=admin&directConnection=true&readPreference=secondaryPreferred");
const seedHello = seedConn.hello();
const conn = seedHello.setName
    ? connect(mongoAuth + seedHello.hosts.join(",") + "/admin?authSource=admin&replicaSet=" + encodeURIComponent(seedHello.setName) +
        "&" + MONGO_QUERY)
    : seedConn;
print("CONN " + (seedHello.setName ? "replicaSet=" + seedHello.setName + " members=" + seedHello.hosts.length : "standalone"));
// The connected user's rights (reported, not enforced): PRIV write|read|unknown <roles>.
try {
    const status = seedConn.getSiblingDB("admin").runCommand({ connectionStatus: 1, showPrivileges: true });
    const info = (status && status.authInfo) || {};
    const writeActions = ["insert", "update", "remove", "dropCollection", "dropDatabase", "createCollection",
        "createIndex", "dropIndex", "renameCollectionSameDB", "applyOps", "bypassDocumentValidation"];
    const canWrite = (info.authenticatedUserPrivileges || []).some(p => (p.actions || []).some(a => writeActions.indexOf(a) >= 0));
    const roles = (info.authenticatedUserRoles || []).map(r => r.role + "@" + r.db).join(",") || "-";
    print("PRIV " + (canWrite ? "write" : "read") + " " + roles);
} catch (e) {
    print("PRIV unknown -");
}
JS
    # Only this short runner crosses the exec request: password (first stdin line) into a shell variable, the rest of
    # stdin (the JavaScript) into a private temporary file, mongosh gets the password on stdin via printf (a builtin).
    read -r -d '' remote <<'SH' || true
umask 077; d="$(mktemp -d)" || exit 1; trap 'rm -rf "$d"' EXIT; IFS= read -r pw; cat >"$d/run.js"
printf '%s\n' "$pw" | mongosh --quiet --nodb "$d/run.js"
SH
    rc=0
    # User and query go in as constants of their own (a validated name, a fixed string of the caller), not by pattern
    # substitution: bash >= 5.2 reads "&" in the replacement of ${x//pattern/replacement} as the matched text.
    { printf '%s\n' "$MONGO_PW"
      printf 'const MONGO_USER = "%s";\nconst MONGO_QUERY = "%s";\n%s\n%s\n' "$MONGO_USER" "$query" "$prelude" "$params"
      cat "$js"; } \
        | "${MONGO_KUBECTL[@]}" exec -i "$MONGO_POD" -c "$MONGO_CONTAINER" -- sh -c "$remote" >"$out" 2>"$MONGO_WORK/mongosh.err" || rc=$?
    return "$rc"
}

mongo_show_error() {
    # mongosh errors do not contain the password; strip any credentials from URIs anyway.
    sed -E 's#//[^/@[:space:]]*@#//***@#g' "$MONGO_WORK/mongosh.err" | grep -v -E 'EACCES|history' | tail -3 >&2 || true
}

# Deny list shared by the guards: write-capable collection/database calls, server commands, $out/$merge stages, dynamic
# code (eval/Function/require/load), Reflect/Proxy/globalThis, the replica-set and sharding helpers (rs./sh.), and member
# access by string literal or computed key (obj["insertOne"], obj[k]), which would hide a call from the other patterns.
# A write method is refused as a member name at all, called or not (so `const put = coll.insertOne` cannot alias it),
# and as a key in an object pattern or literal (so `const { insertOne: put } = coll` cannot either); `.call`, `.apply`
# and `.bind` are refused, and so is `getDB(`. A write method name is refused as a bare word too (no dot before it), and
# so is the `with (...)` statement, which would bring a collection's methods into scope as bare names. Comments are
# scanned too. Each script removes nothing from this list; it adds what it refuses beyond it and names the one call it
# allows (see the guard of each script).
MONGO_WRITE_NAMES='insert|update|replace|save|drop|create|rename|remove|deleteMany|bulkWrite|initializeOrderedBulkOp|initializeUnorderedBulkOp|findAndModify|findOneAnd|mapReduce|watch|runCommand|adminCommand|grant|revoke|setProfilingLevel|fsync|shutdown|killOp|compact|reIndex|hideIndex|unhideIndex|convertToCapped|getCollectionWriteable|changeUserPassword|ensureIndex|reconfig|stepDown|setFeatureCompatibilityVersion'
MONGO_DENY_PATTERNS=(
    "\\.[[:space:]]*($MONGO_WRITE_NAMES)[A-Za-z]*([^A-Za-z0-9_\$]|\$)"
    "(^|[^A-Za-z0-9_\$.])($MONGO_WRITE_NAMES|deleteOne)[A-Za-z]*([^A-Za-z0-9_\$]|\$)"
    '(^|[^A-Za-z0-9_$.])with[[:space:]]*\('
    "[{,][[:space:]]*($MONGO_WRITE_NAMES|delete|aggregate)[A-Za-z]*[[:space:]]*[:,}]"
    '\.[[:space:]]*(call|apply|bind|getDB)[[:space:]]*\('
    '\$(out|merge)'
    '(^|[^A-Za-z0-9_$.])(eval|Function|require|load|runCommand|adminCommand)[[:space:]]*\('
    '(^|[^A-Za-z0-9_$])(Reflect|Proxy|globalThis|rs|sh)[[:space:]]*\.'
    '[]A-Za-z0-9_$)][[:space:]]*\[[[:space:]]*[A-Za-z_$]'
    '[]A-Za-z0-9_$)][[:space:]]*\[[[:space:]]*["'"'"'`]'
)

# mongo_handle_guard <js-file> <allowed call>...: every getCollection(...) and getSiblingDB(...) in the file must be one
# of the allowed calls, written exactly (e.g. 'getCollection("RtAssociation")'); a computed name or an alias of the
# method (no "(" right after it) is refused. 0 = clean, 1 = refused.
mongo_handle_guard() {
    local file="$1" call allowed refused=0
    shift
    if grep -n -E 'get(Collection|SiblingDB)([^A-Za-z(]|$)' "$file" >&2; then
        echo "refusing: $(basename "$file") uses getCollection/getSiblingDB without a direct call" >&2; refused=1
    fi
    while IFS= read -r call; do
        [ -n "$call" ] || continue
        allowed=false
        for a in "$@"; do [ "$call" = "$a" ] && allowed=true; done
        [ "$allowed" = true ] || { echo "refusing: $(basename "$file") opens $call, not in its allow list" >&2; refused=1; }
    done <<EOF
$(grep -o -E 'get(Collection|SiblingDB)[[:space:]]*\([^)]*\)?' "$file")
EOF
    return "$refused"
}

# mongo_deny_guard <js-file>: 0 = none of the deny patterns matches, 1 = refused (matches printed on stderr).
mongo_deny_guard() {
    local file="$1" p refused=0
    [ -f "$file" ] || { echo "refusing: $file is missing" >&2; return 1; }
    for p in "${MONGO_DENY_PATTERNS[@]}"; do
        if grep -n -E -e "$p" "$file" >&2; then
            echo "refusing: $(basename "$file") contains a write-capable call (pattern: $p)" >&2
            refused=1
        fi
    done
    return "$refused"
}
