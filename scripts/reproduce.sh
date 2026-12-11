#!/usr/bin/env bash
# main（脆弱性のある構成）で、4つの層の穴がそのまま再現できることを確かめる。
# 1件でも期待と違えば終了コード 1 で止まる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-20760}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-file-transfer-lab"

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="'"${SERVICE_ID}"'" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} did not become ready on ${BASE_URL}" >&2
  exit 1
fi

start_max_id="$(docker compose exec -T db psql -U postgres -d lab_transfer -t -A -c "SELECT coalesce(max(log_id), 0) FROM download_audit_logs;")"
if ! [[ "$start_max_id" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not read download_audit_logs (got '${start_max_id}')" >&2
  exit 1
fi

# 目印は実行のたびに変える（前回の結果の残りを合格と数えないため）
MARK="mk$(date +%s)${RANDOM}"

python3 - "$BASE_URL" "$MARK" <<'PY'
import json, sys, urllib.error, urllib.request

base, mark = sys.argv[1], sys.argv[2]
OWNER, RECIPIENT, OTHER = "demo_tok_owner", "demo_tok_recipient", "demo_tok_other"


def req(method, path, key=None, body=None):
    data = None if body is None else json.dumps(body).encode("utf-8")
    r = urllib.request.Request(base + path, data=data, method=method)
    if key:
        r.add_header("Authorization", "Bearer " + key)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    sys.exit(1)


print("=== [1] Layer 1: public link (anyone who knows the URL can download) ===")
st, body = req("GET", "/s/lnk-nl-0902a")
if st != 200 or "member0001@example.invalid" not in body:
    fail(f"expected anonymous download of the seeded public share to succeed, got {st}")
st, body = req("POST", "/api/shares", OWNER, {
    "file_name": f"extract_{mark}.csv",
    "content": f"user_id,email,newsletter_opt_in\nLAB-U-9001,{mark}@example.invalid,希望する\n",
    "recipients": [2],
})
if st != 201:
    fail(f"expected share creation to return 201, got {st} {body[:200]}")
new = json.loads(body)
if new.get("visibility") != "public":
    fail(f"expected default visibility 'public' on main, got {new.get('visibility')}")
st, body = req("GET", new["url"])
if st != 200 or mark not in body:
    fail(f"expected anonymous download of a new default share to succeed, got {st}")
print(f"REPRODUCED [1]: seeded share and a new share (default visibility=public) were downloaded without login (marker {mark}).")

print("=== [2] Layer 2: link is the only key (non-recipient employee can download) ===")
st, body = req("GET", "/s/lnk-contact-0902b", OTHER)
if st != 200 or "090-0000-0011" not in body:
    fail(f"expected non-recipient employee to download the internal share, got {st}")
st, body = req("GET", new["url"], OTHER)
if st != 200 or mark not in body:
    fail(f"expected non-recipient employee to download the new share, got {st}")
print("REPRODUCED [2]: a logged-in employee who is not a recipient downloaded both shares.")

print("=== [3] Layer 3: expiry and revoke are recorded but not enforced ===")
st, body = req("GET", "/s/lnk-old-0826c", RECIPIENT)
if st != 200 or "member0101@example.invalid" not in body:
    fail(f"expected the expired share to still be downloadable on main, got {st}")
st, body = req("DELETE", f"/api/shares/{new['share_id']}", OWNER)
if st != 200:
    fail(f"expected owner revoke to return 200, got {st}")
st, body = req("GET", new["url"])
if st != 200 or mark not in body:
    fail(f"expected the revoked share to still be downloadable on main, got {st}")
print("REPRODUCED [3]: an expired share and a revoked share were still downloadable.")
PY

echo "=== [4] Layer 4: downloads leave no record ==="
new_rows="$(docker compose exec -T db psql -U postgres -d lab_transfer -t -A -c "SELECT count(*) FROM download_audit_logs WHERE log_id > ${start_max_id};")"
if [[ "$new_rows" != "0" ]]; then
  echo "FAIL: expected 0 new download records on vulnerable main, got '${new_rows}'" >&2
  exit 1
fi
echo "REPRODUCED [4]: 6 downloads (including anonymous ones) left 0 rows in download_audit_logs."
echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
