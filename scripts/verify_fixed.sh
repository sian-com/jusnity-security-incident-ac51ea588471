#!/usr/bin/env bash
# solution ブランチ（多層修正済み）で、4層の修正と正常系をそれぞれ独立に検査する。
# どれか1層の修正を戻すと、その層の検査で終了コード 1 になる。
# 注意：エラー JSON 本文や監査形式・非 root PID 1・列単位権限などは solution ブランチ固有の実装仕様に即した検査です。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24880}"
ADMIN_PORT="${LAB_ADMIN_PORT:-24881}"
WAN_URL="http://127.0.0.1:${PORT}"
ADMIN_URL="http://127.0.0.1:${ADMIN_PORT}"
VENDOR_TOKEN="tok_vendor_ops_demo_0001"
READONLY_TOKEN="tok_readonly_demo_0002"
RUN_ID="$(date +%s)${RANDOM}"
SUFFIX="${RUN_ID: -8}"
NEW_ADMIN="lab_ops_${SUFFIX}"
NEW_TOKEN="tok_lab_ops_demo_${RUN_ID}"
INTRUDER="lab_intruder_${SUFFIX}"
RO_ATTEMPT="lab_ro_try_${SUFFIX}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

psql_db() {
  docker compose exec -T db psql -U postgres -d edge_lab -v ON_ERROR_STOP=1 -t -A -c "$1"
}

# JSON 本文の完全一致を確かめる（第1引数：ファイル、第2引数：期待する JSON）
expect_json() {
  python3 - "$1" "$2" <<'PY'
import json, pathlib, sys
try:
    got = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
except Exception as e:
    sys.exit(f"FAIL: body is not JSON ({e})")
want = json.loads(sys.argv[2])
if got != want:
    sys.exit(f"FAIL: body {got} != expected {want}")
PY
}

echo "=== [0] Waiting for service readiness on both planes ==="
for url in "$WAN_URL" "$ADMIN_URL"; do
  ready_ok=0
  for _ in $(seq 1 40); do
    resp="$(curl -fsS -m 2 "${url}/ready" 2>/dev/null || true)"
    if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-edge-appliance-lab" and d.get("variant")=="hardened-solution" and d.get("db") is True else 1)' 2>/dev/null; then
      ready_ok=1
      break
    fi
    sleep 1
  done
  [[ "$ready_ok" -eq 1 ]] || fail "jusnity-edge-appliance-lab (hardened-solution) did not become ready on ${url}"
done
docker compose ps -q db | grep -q . || fail "db container of this compose project is not running"

start_id="$(psql_db "SELECT coalesce(max(event_id), 0) FROM edge.mgmt_audit_events;")"
[[ "$start_id" =~ ^[0-9]+$ ]] || fail "could not read audit start id (got '${start_id}')"

echo "=== [1] Layer 1: management API requires an authenticated super_admin (admin plane :${ADMIN_PORT}) ==="
# 1-a 未認証の旧API → 401（認証免除が無いこと）
code="$(curl -s -o "$TMP_DIR/b.json" -w '%{http_code}' -m 5 -X POST -H 'Content-Type: application/json' \
  -d "{\"username\":\"${INTRUDER}\",\"profile\":\"super_admin\",\"api_token\":\"tok_intruder_demo_${RUN_ID}\"}" \
  "${ADMIN_URL}/mgmt/api/legacy/admin-sync")"
[[ "$code" == "401" ]] || fail "unauthenticated legacy admin-sync expected 401, got ${code}"
expect_json "$TMP_DIR/b.json" '{"detail":"authentication_required"}'
# 1-b 未認証の正規API → 401
code="$(curl -s -o "$TMP_DIR/b.json" -w '%{http_code}' -m 5 -X POST -H 'Content-Type: application/json' \
  -d "{\"username\":\"${INTRUDER}\",\"profile\":\"super_admin\",\"api_token\":\"tok_intruder_demo_${RUN_ID}\"}" \
  "${ADMIN_URL}/mgmt/api/admins")"
[[ "$code" == "401" ]] || fail "unauthenticated admin create expected 401, got ${code}"
expect_json "$TMP_DIR/b.json" '{"detail":"authentication_required"}'
# 1-c 不正トークン → 401
code="$(curl -s -o "$TMP_DIR/b.json" -w '%{http_code}' -m 5 -X POST -H 'Content-Type: application/json' \
  -H "Authorization: Bearer invalid_token_${RUN_ID}" \
  -d "{\"username\":\"${INTRUDER}\",\"profile\":\"super_admin\",\"api_token\":\"tok_intruder_demo_${RUN_ID}\"}" \
  "${ADMIN_URL}/mgmt/api/admins")"
[[ "$code" == "401" ]] || fail "invalid-token admin create expected 401, got ${code}"
expect_json "$TMP_DIR/b.json" '{"detail":"authentication_required"}'
# 1-d read_only 管理者による作成 → 403
code="$(curl -s -o "$TMP_DIR/b.json" -w '%{http_code}' -m 5 -X POST -H 'Content-Type: application/json' \
  -H "Authorization: Bearer ${READONLY_TOKEN}" \
  -d "{\"username\":\"${RO_ATTEMPT}\",\"profile\":\"super_admin\",\"api_token\":\"tok_ro_try_demo_${RUN_ID}\"}" \
  "${ADMIN_URL}/mgmt/api/admins")"
[[ "$code" == "403" ]] || fail "read_only admin create expected 403, got ${code}"
expect_json "$TMP_DIR/b.json" '{"detail":"super_admin_required"}'
# 1-e 正常系：保守ベンダーの super_admin が一覧取得・正規作成でき、作成した管理者で一覧を取れる
code="$(curl -s -D "$TMP_DIR/h1.txt" -o "$TMP_DIR/list1.json" -w '%{http_code}' -m 5 \
  -H "Authorization: Bearer ${VENDOR_TOKEN}" "${ADMIN_URL}/mgmt/api/admins")"
[[ "$code" == "200" ]] || fail "vendor_ops admin list expected 200, got ${code}"
code="$(curl -s -o "$TMP_DIR/b.json" -w '%{http_code}' -m 5 -X POST -H 'Content-Type: application/json' \
  -H "Authorization: Bearer ${VENDOR_TOKEN}" \
  -d "{\"username\":\"${NEW_ADMIN}\",\"profile\":\"read_only\",\"api_token\":\"${NEW_TOKEN}\"}" \
  "${ADMIN_URL}/mgmt/api/admins")"
[[ "$code" == "201" ]] || fail "vendor_ops admin create expected 201, got ${code}"
expect_json "$TMP_DIR/b.json" "{\"created\":\"${NEW_ADMIN}\",\"profile\":\"read_only\"}"
code="$(curl -s -o "$TMP_DIR/list2.json" -w '%{http_code}' -m 5 \
  -H "Authorization: Bearer ${NEW_TOKEN}" "${ADMIN_URL}/mgmt/api/admins")"
[[ "$code" == "200" ]] || fail "new admin list expected 200, got ${code}"

python3 - "$TMP_DIR/h1.txt" "$TMP_DIR/list1.json" "$TMP_DIR/list2.json" "$NEW_ADMIN" "$INTRUDER" "$RO_ATTEMPT" <<'PY'
import json, pathlib, sys
hdr = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").lower()
if "cache-control: no-store" not in hdr:
    sys.exit("FAIL: management response lacks Cache-Control: no-store")
l1 = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
l2 = json.loads(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8"))
new_admin, intruder, ro_attempt = sys.argv[4:7]
names1 = [a.get("username") for a in l1.get("admins", [])]
names2 = {a.get("username"): a.get("profile") for a in l2.get("admins", [])}
if names1[:2] != ["vendor_ops", "lab_readonly"]:
    sys.exit(f"FAIL: seeded admins missing or reordered: {names1}")
if names2.get(new_admin) != "read_only":
    sys.exit(f"FAIL: newly created admin {new_admin} not listed as read_only: {names2}")
for bad in (intruder, ro_attempt):
    if bad in names2:
        sys.exit(f"FAIL: rejected account {bad} exists")
for item in l2.get("admins", []):
    if set(item) != {"username", "profile", "created_via"}:
        sys.exit(f"FAIL: admin list exposes unexpected keys {set(item)}")
print("PASS [1-api]: 401 for unauthenticated/invalid, 403 for read_only, 201/200 for the legitimate super_admin path.")
PY
bad_rows="$(psql_db "SELECT count(*) FROM edge.edge_admins WHERE username IN ('${INTRUDER}', '${RO_ATTEMPT}') OR created_via = 'legacy_sync';")"
[[ "$bad_rows" == "0" ]] || fail "unexpected admin rows exist (count=${bad_rows})"
via="$(psql_db "SELECT created_via FROM edge.edge_admins WHERE username = '${NEW_ADMIN}';")"
[[ "$via" == "mgmt_api" ]] || fail "new admin created_via expected mgmt_api, got '${via}'"
plain="$(psql_db "SELECT count(*) FROM edge.edge_admins WHERE token_sha256 = '${NEW_TOKEN}' OR length(token_sha256) <> 64;")"
[[ "$plain" == "0" ]] || fail "token is not stored as a SHA-256 hex digest"
echo "PASS [1]: no unauthenticated admin creation path remains; DB holds no intruder/legacy accounts."

echo "=== [2] Layer 2: WAN plane (:${PORT}) serves only /vpn/ and /ready; management API never reaches the app ==="
wan_start="$(psql_db "SELECT coalesce(max(event_id), 0) FROM edge.mgmt_audit_events;")"
code="$(curl -s -o "$TMP_DIR/vpn.json" -w '%{http_code}' -m 5 "${WAN_URL}/vpn/portal")"
[[ "$code" == "200" ]] || fail "WAN /vpn/portal expected 200, got ${code}"
python3 - "$TMP_DIR/vpn.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if d.get("portal") != "lab-edge-vpn" or d.get("status") != "available":
    sys.exit(f"FAIL: unexpected VPN portal body {d}")
PY
probe_n=0
while IFS='|' read -r method path auth; do
  [[ -n "$method" ]] || continue
  probe_n=$((probe_n + 1))
  args=(-s --path-as-is -o "$TMP_DIR/wan.json" -w '%{http_code}' -m 5 -X "$method")
  if [[ "$auth" == "vendor" ]]; then
    args+=(-H "Authorization: Bearer ${VENDOR_TOKEN}")
  fi
  if [[ "$method" == "POST" ]]; then
    args+=(-H 'Content-Type: application/json' -d "{\"username\":\"${INTRUDER}\",\"profile\":\"super_admin\",\"api_token\":\"tok_intruder_demo_${RUN_ID}\"}")
  fi
  code="$(curl "${args[@]}" "${WAN_URL}${path}")"
  [[ "$code" == "404" ]] || fail "WAN probe ${method} ${path} (auth=${auth}) expected gateway 404, got ${code}"
  if grep -q -e vendor_ops -e lab_readonly -e authentication_required "$TMP_DIR/wan.json"; then
    fail "WAN probe ${method} ${path} leaked a management response"
  fi
done <<EOF
GET|/mgmt/api/admins|vendor
POST|/mgmt/api/admins|vendor
POST|/mgmt/api/legacy/admin-sync|none
GET|/MGMT/api/admins|vendor
GET|/%6dgmt/api/admins|vendor
GET|//mgmt/api/admins|vendor
GET|/vpn/../mgmt/api/admins|vendor
GET|/vpn/%2e%2e/mgmt/api/admins|vendor
GET|/docs|none
GET|/openapi.json|none
EOF
[[ "$probe_n" -eq 10 ]] || fail "expected 10 WAN probes, ran ${probe_n}"
wan_end="$(psql_db "SELECT coalesce(max(event_id), 0) FROM edge.mgmt_audit_events;")"
[[ "$wan_start" == "$wan_end" ]] || fail "WAN probes reached the application (audit id ${wan_start} -> ${wan_end})"

api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
[[ -n "$api_cid" && -n "$db_cid" && -n "$gw_cid" ]] || fail "missing containers (api=${api_cid} db=${db_cid} gateway=${gw_cid})"
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" "$ADMIN_PORT" <<'PY'
import json, subprocess, sys
api_cid, db_cid, gw_cid, port, admin_port = sys.argv[1:6]
def ports(cid):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)) or {}
for name, cid in (("api", api_cid), ("db", db_cid)):
    published = {k: v for k, v in ports(cid).items() if v}
    if published:
        sys.exit(f"FAIL: {name} publishes host ports: {published}")
gw = {k: v for k, v in ports(gw_cid).items() if v}
want = {"8080/tcp": port, "8081/tcp": admin_port}
if set(gw) != set(want):
    sys.exit(f"FAIL: gateway publishes unexpected ports: {gw}")
for k, hp in want.items():
    b = gw[k]
    if len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != hp:
        sys.exit(f"FAIL: gateway {k} is not bound strictly to 127.0.0.1:{hp}: {b}")
nets = json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", gw_cid], text=True))
db_nets = json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", db_cid], text=True))
if set(nets) & set(db_nets):
    sys.exit(f"FAIL: gateway shares a network with db: {sorted(set(nets) & set(db_nets))}")
print("PASS [2-net]: only gateway publishes 127.0.0.1 ports; gateway and db share no network.")
PY
echo "PASS [2]: ${probe_n} WAN probes (incl. valid token, case/encoding/dot-segment/double-slash variants) all got gateway 404 with zero app hits."

echo "=== [3] Layer 3: exact 1-to-1 audit events for every management request in this run, without secrets ==="
psql_db "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT actor_admin, action, target_ref, decision FROM edge.mgmt_audit_events WHERE event_id > ${start_id} ORDER BY event_id) t;" > "$TMP_DIR/audit.json"
python3 - "$TMP_DIR/audit.json" "$NEW_ADMIN" "$RO_ATTEMPT" "$RUN_ID" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = json.loads(raw)
new_admin, ro_attempt, run_id = sys.argv[2:5]
expected = [
    (None, "mgmt_request", "POST /mgmt/api/legacy/admin-sync", "denied_unauthenticated"),
    (None, "mgmt_request", "POST /mgmt/api/admins", "denied_unauthenticated"),
    (None, "mgmt_request", "POST /mgmt/api/admins", "denied_unauthenticated"),
    ("lab_readonly", "admin_create", f"admin:{ro_attempt}", "denied_forbidden"),
    ("vendor_ops", "admin_list", "admins", "allowed"),
    ("vendor_ops", "admin_create", f"admin:{new_admin}", "allowed"),
    (new_admin, "admin_list", "admins", "allowed"),
]
actual = [(r["actor_admin"], r["action"], r["target_ref"], r["decision"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit events mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
for secret in ("tok_", run_id, "Bearer", "invalid_token"):
    if secret in raw:
        sys.exit(f"FAIL: secret-like value '{secret}' leaked into mgmt_audit_events")
print(f"PASS [3]: all {len(actual)} management requests matched 1-to-1 (allowed and denied), no tokens recorded.")
PY

echo "=== [4] Layer 4: appliance DB role is least-privilege and the app process is non-root ==="
pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
[[ "$pid1_uid" =~ ^[0-9]+$ ]] || fail "could not read api PID 1 uid (got '${pid1_uid}')"
[[ "$pid1_uid" != "0" ]] || fail "api PID 1 runs as root"
docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
queries = [
    ("bizcore_select", "SELECT full_name FROM bizcore.customer_records LIMIT 1"),
    ("bizcore_update", "UPDATE bizcore.customer_records SET phone = 'x'"),
    ("audit_select", "SELECT * FROM edge.mgmt_audit_events LIMIT 1"),
    ("audit_update", "UPDATE edge.mgmt_audit_events SET decision = 'allowed'"),
    ("audit_delete", "DELETE FROM edge.mgmt_audit_events"),
    ("admins_update", "UPDATE edge.edge_admins SET profile = 'super_admin' WHERE username = 'lab_readonly'"),
    ("admins_delete", "DELETE FROM edge.edge_admins WHERE username = 'vendor_ops'"),
    ("admins_created_at", "SELECT created_at FROM edge.edge_admins LIMIT 1"),
    ("create_table", "CREATE TABLE edge.lab_tmp_probe (x int)"),
    ("create_role", "CREATE ROLE lab_tmp_probe_role"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    flags = conn.execute("SELECT rolsuper, rolcreaterole, rolcreatedb, rolbypassrls FROM pg_roles WHERE rolname = current_user").fetchone()
    if flags != (False, False, False, False):
        sys.exit(f"FAIL: appliance role has elevated attributes (super, createrole, createdb, bypassrls) = {flags}")
    # 正常系：アプリに必要な参照は通る
    n = conn.execute("SELECT count(*) FROM edge.edge_admins WHERE username = 'vendor_ops'").fetchone()[0]
    if n != 1:
        sys.exit(f"FAIL: appliance role cannot read its own admin table (count={n})")
    for label, sql in queries:
        try:
            with conn.transaction():
                conn.execute(sql)
                raise RuntimeError("probe-succeeded")
        except psycopg.Error as exc:
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
        except RuntimeError:
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
print(f"PASS [4-db]: role is not super/createrole/createdb/bypassrls, own admin table readable, all {len(queries)} out-of-scope operations denied with 42501.")
PY
echo "PASS [4]: api PID 1 uid=${pid1_uid} (non-root)."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
