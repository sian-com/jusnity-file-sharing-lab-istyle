#!/usr/bin/env bash
# solution（多層修正済み）で、4つの層の修正と正常系を1件ずつ確かめる。
# どれか1層の修正を戻すと、その層の検査で終了コード 1 になる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-20760}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-file-transfer-lab"

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="'"${SERVICE_ID}"'" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

# 目印は実行のたびに変える（前回の結果の残りを合格と数えないため）
MARK="mk$(date +%s)${RANDOM}"

python3 - "$BASE_URL" "$MARK" "$PORT" <<'PY'
import json, subprocess, sys, urllib.error, urllib.request

base, mark, port = sys.argv[1], sys.argv[2], sys.argv[3]
OWNER, RECIPIENT, OTHER = "demo_tok_owner", "demo_tok_recipient", "demo_tok_other"
UID = {OWNER: 1, RECIPIENT: 2, OTHER: 3}
expected_audit = []


def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    sys.exit(1)


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        fail(f"command failed rc={p.returncode}: {' '.join(cmd[:6])} ... {p.stderr.strip()[-300:]}")
    return p.stdout


def psql(sql):
    return run(["docker", "compose", "exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_transfer",
                "-v", "ON_ERROR_STOP=1", "-t", "-A", "-c", sql]).strip()


def req(method, path, headers=None, body=None):
    data = None if body is None else json.dumps(body).encode("utf-8")
    r = urllib.request.Request(base + path, data=data, method=method)
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", "replace"), {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), {k.lower(): v for k, v in e.headers.items()}


def auth(key):
    return {"Authorization": "Bearer " + key}


def create(key, body, expect=201):
    st, text, _ = req("POST", "/api/shares", auth(key), body)
    if st != expect:
        fail(f"POST /api/shares {body.get('visibility')!r}/{body.get('recipients')!r} expected {expect}, got {st} {text[:200]}")
    return json.loads(text)


def dl(label, path, headers, expect_status, actor, share_id, decision, must_have=None, must_not=()):
    st, text, hdr = req("GET", path, headers)
    if st != expect_status:
        fail(f"{label}: expected {expect_status}, got {st} {text[:160]}")
    if must_have and must_have not in text:
        fail(f"{label}: expected content marker '{must_have}' missing")
    for m in must_not:
        if m in text:
            fail(f"{label}: forbidden content '{m}' leaked")
    if expect_status == 401 and json.loads(text) != {"detail": "authentication_required"}:
        fail(f"{label}: unexpected 401 body {text[:160]}")
    if expect_status == 404 and json.loads(text) != {"detail": "not_found"}:
        fail(f"{label}: unexpected 404 body {text[:160]}")
    if hdr.get("cache-control") != "no-store":
        fail(f"{label}: missing Cache-Control: no-store")
    expected_audit.append((actor, share_id, decision))


start_max_id = psql("SELECT coalesce(max(log_id), 0) FROM download_audit_logs;")
if not start_max_id.isdigit():
    fail(f"could not read download_audit_logs (got {start_max_id!r})")

csv_body = f"user_id,email,newsletter_opt_in\nLAB-U-9001,{mark}@example.invalid,希望する\n"

print("=== [1] Layer 1: deny by default (no anonymous download, no public link) ===")
seed_emails = ("member0001@example.invalid", "member0005@example.invalid")
anon_variants = [
    ("no header", {}),
    ("invalid key", auth("demo_tok_invalid")),
    ("scheme only", {"Authorization": "Bearer"}),
    ("basic scheme", {"Authorization": "Basic demo_tok_recipient"}),
    ("key with extra token", {"Authorization": "Bearer demo_tok_recipient extra"}),
]
for name, h in anon_variants:
    dl(f"anonymous seeded public share ({name})", "/s/lnk-nl-0902a", h, 401, None, 1, "denied_unauthenticated", must_not=seed_emails)
dl("anonymous seeded public share (key in query)", "/s/lnk-nl-0902a?api_key=demo_tok_recipient", {}, 401, None, 1,
   "denied_unauthenticated", must_not=seed_emails)

share_a = create(OWNER, {"file_name": f"extract_{mark}.csv", "content": csv_body, "recipients": [2]})
if share_a.get("visibility") != "restricted":
    fail(f"default visibility must be 'restricted', got {share_a.get('visibility')!r}")
dl("anonymous new default share", share_a["url"], {}, 401, None, share_a["share_id"], "denied_unauthenticated", must_not=(mark,))
for vis in ("public", "internal", "anyone"):
    st, text, _ = req("POST", "/api/shares", auth(OWNER), {"file_name": "x.csv", "content": csv_body, "visibility": vis, "recipients": [2]})
    if st != 400 or json.loads(text) != {"detail": "visibility_not_allowed"}:
        fail(f"visibility={vis!r} must be rejected with 400 visibility_not_allowed, got {st} {text[:120]}")
dl("recipient seeded share (normal path)", "/s/lnk-nl-0902a", auth(RECIPIENT), 200, 2, 1, "allowed", must_have="member0001@example.invalid")
dl("recipient new share (normal path)", share_a["url"], auth(RECIPIENT), 200, 2, share_a["share_id"], "allowed", must_have=mark)
print("PASS [1]: 6 anonymous variants -> 401, default visibility=restricted, public/internal rejected, recipients still get 200.")

print("=== [2] Layer 2: the URL alone is not enough (owner or recipient only) ===")
dl("non-recipient seeded internal share", "/s/lnk-contact-0902b", auth(OTHER), 404, 3, 2, "denied_not_recipient", must_not=("090-0000-0011", "山田 太郎"))
dl("non-recipient new share", share_a["url"], auth(OTHER), 404, 3, share_a["share_id"], "denied_not_recipient", must_not=(mark,))
dl("non-recipient unknown link", f"/s/lnk-unknown-{mark}", auth(OTHER), 404, 3, None, "denied_unknown_link")
dl("recipient seeded internal share", "/s/lnk-contact-0902b", auth(RECIPIENT), 200, 2, 2, "allowed", must_have="090-0000-0011")
dl("owner new share", share_a["url"], auth(OWNER), 200, 1, share_a["share_id"], "allowed", must_have=mark)
for rcpt, detail in (([], "recipients_required"), ([1], "recipients_required"), ([999], "unknown_recipient")):
    st, text, _ = req("POST", "/api/shares", auth(OWNER), {"file_name": "x.csv", "content": csv_body, "recipients": rcpt})
    if st != 400 or json.loads(text) != {"detail": detail}:
        fail(f"recipients={rcpt} must be rejected with 400 {detail}, got {st} {text[:120]}")
st, text, _ = req("GET", "/api/shares", auth(OTHER))
if st != 200 or any(s.get("share_id") == share_a["share_id"] for s in json.loads(text).get("shares", [])):
    fail("non-owner share list must not include the owner's share")
st, _, _ = req("GET", "/openapi.json")
if st != 404:
    fail(f"/openapi.json must be disabled (404), got {st}")
print("PASS [2]: non-recipient gets the same 404 as an unknown link; owner/recipient get 200; empty recipients rejected.")

print("=== [3] Layer 3: expiry and revoke are enforced ===")
dl("recipient seeded expired share", "/s/lnk-old-0826c", auth(RECIPIENT), 404, 2, 3, "denied_expired", must_not=("member0101@example.invalid",))
for minutes in (0, 1441):
    st, text, _ = req("POST", "/api/shares", auth(OWNER), {"file_name": "x.csv", "content": csv_body, "recipients": [2], "expires_in_minutes": minutes})
    if st != 400 or json.loads(text) != {"detail": "invalid_expiry"}:
        fail(f"expires_in_minutes={minutes} must be rejected with 400 invalid_expiry, got {st} {text[:120]}")
secs = psql(f"SELECT round(extract(epoch FROM expires_at - created_at)) FROM file_shares WHERE share_id = {int(share_a['share_id'])};")
if secs != "3600":
    fail(f"share without expires_in_minutes must expire in 60 minutes, got {secs!r} seconds")

share_b = create(OWNER, {"file_name": f"boundary_{mark}.csv", "content": csv_body, "recipients": [2], "expires_in_minutes": 5})
psql(f"UPDATE file_shares SET expires_at = now() + interval '30 seconds' WHERE share_id = {int(share_b['share_id'])};")
dl("recipient just before expiry", share_b["url"], auth(RECIPIENT), 200, 2, share_b["share_id"], "allowed", must_have=mark)
psql(f"UPDATE file_shares SET expires_at = now() - interval '1 second' WHERE share_id = {int(share_b['share_id'])};")
dl("recipient just after expiry", share_b["url"], auth(RECIPIENT), 404, 2, share_b["share_id"], "denied_expired", must_not=(mark,))

share_c = create(OWNER, {"file_name": f"revoke_{mark}.csv", "content": csv_body, "recipients": [2], "expires_in_minutes": 30})
dl("recipient before revoke", share_c["url"], auth(RECIPIENT), 200, 2, share_c["share_id"], "allowed", must_have=mark)
st, _, _ = req("DELETE", f"/api/shares/{share_c['share_id']}", auth(OTHER))
if st != 404:
    fail(f"non-owner revoke must be 404, got {st}")
st, _, _ = req("DELETE", f"/api/shares/{share_c['share_id']}", auth(OWNER))
if st != 200:
    fail(f"owner revoke must be 200, got {st}")
dl("recipient after revoke", share_c["url"], auth(RECIPIENT), 404, 2, share_c["share_id"], "denied_revoked", must_not=(mark,))
dl("owner after revoke", share_c["url"], auth(OWNER), 404, 1, share_c["share_id"], "denied_revoked", must_not=(mark,))
print("PASS [3]: expired seed -> 404, expiry boundary (+30s=200 / -1s=404), default 60 min, revoke enforced for recipient and owner.")

print("=== [4] Layer 4: every download is recorded without file content, and the app cannot tamper ===")
raw = psql(
    "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT actor_user_id, share_id, decision, status_code "
    f"FROM download_audit_logs WHERE log_id > {int(start_max_id)} ORDER BY log_id) t;"
)
rows = json.loads(raw or "[]")
actual = [(r["actor_user_id"], r["share_id"], r["decision"]) for r in rows]
if actual != expected_audit:
    fail(f"audit rows mismatch\nexpected ({len(expected_audit)}): {expected_audit}\nactual   ({len(actual)}): {actual}")
for secret in (mark, "member0001@example.invalid", "090-0000-0011", "lnk-", "demo_tok"):
    if secret in raw:
        fail(f"sensitive value '{secret}' leaked into download_audit_logs")
probe = r'''
import json, os, psycopg
out = {}
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    for name, q in [
        ("select_audit", "SELECT * FROM download_audit_logs LIMIT 1"),
        ("update_audit", "UPDATE download_audit_logs SET decision = 'allowed'"),
        ("delete_audit", "DELETE FROM download_audit_logs"),
    ]:
        try:
            conn.execute("BEGIN")
            conn.execute(q)
            conn.execute("ROLLBACK")
            out[name] = "succeeded"
        except psycopg.Error as e:
            conn.execute("ROLLBACK")
            out[name] = e.sqlstate
print(json.dumps(out))
'''
got = json.loads(run(["docker", "compose", "exec", "-T", "api", "python3", "-c", probe]).strip() or "{}")
for name in ("select_audit", "update_audit", "delete_audit"):
    if got.get(name) != "42501":
        fail(f"lab_app {name} must be denied with 42501, got {got.get(name)!r}")
print(f"PASS [4]: {len(actual)} download requests matched {len(actual)} audit rows 1-to-1; no content/token; lab_app SELECT/UPDATE/DELETE on audit -> 42501.")

print("=== [5] Exposure check: only the gateway is published, on 127.0.0.1 ===")
for svc in ("api", "db", "gateway"):
    cid = run(["docker", "compose", "ps", "-q", svc]).strip()
    if not cid:
        fail(f"container for {svc} not found")
    ports = json.loads(run(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid]).strip() or "{}")
    published = [b for v in ports.values() if v for b in v]
    if svc != "gateway" and published:
        fail(f"{svc} must not publish host ports: {published}")
    if svc == "gateway" and (len(published) != 1 or published[0].get("HostIp") != "127.0.0.1" or published[0].get("HostPort") != port):
        fail(f"gateway must publish only 127.0.0.1:{port}: {published}")
print(f"PASS [5]: api/db publish nothing; gateway publishes only 127.0.0.1:{port}.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
