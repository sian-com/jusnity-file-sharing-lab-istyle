"""教材用の模擬ファイル転送サービス（solution：多層修正済み）。

実在するサービスの実装・画面・URL の形を写したものではありません。
架空データだけを扱う、ローカル演習用の最小構成です。
"""
import os
import re
import secrets

import psycopg
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-file-transfer-lab"
VARIANT = "hardened-solution"

DEFAULT_EXPIRES_MIN = 60
MAX_EXPIRES_MIN = 1440
NO_STORE = {"Cache-Control": "no-store"}

app = FastAPI(title="lab file transfer (hardened solution)", openapi_url=None, docs_url=None, redoc_url=None)


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


def current_user(authorization: str | None):
    # Authorization: Bearer <key> の形だけを受け付ける。クエリ文字列などでのキー指定は見ない
    if not authorization:
        return None
    scheme, _, key = authorization.partition(" ")
    key = key.strip()
    if scheme.lower() != "bearer" or not key or " " in key:
        return None
    with db() as conn:
        row = conn.execute(
            "SELECT user_id, display_name FROM lab_users WHERE api_key = %s", (key,)
        ).fetchone()
    if not row:
        return None
    return {"user_id": row[0], "display_name": row[1]}


def audit(conn, actor_user_id, share_id, decision, status_code):
    # ファイルの中身・共有のトークン・APIキーは記録しない
    conn.execute(
        "INSERT INTO download_audit_logs (actor_user_id, share_id, decision, status_code) VALUES (%s, %s, %s, %s)",
        (actor_user_id, share_id, decision, status_code),
    )


class ShareIn(BaseModel):
    file_name: str
    content: str
    visibility: str | None = None
    recipients: list[int] | None = None
    expires_in_minutes: int | None = None


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(*) FROM file_shares").fetchone()[0]
    return {"service": SERVICE_ID, "variant": VARIANT, "shares_seeded": n}


@app.get("/", response_class=HTMLResponse)
def index():
    return (
        "<!doctype html><meta charset='utf-8'><title>lab file transfer</title>"
        "<h1>教材用の模擬ファイル転送サービス</h1>"
        "<p>POST /api/shares でファイルを置き、/s/{share_token} から取得します（架空データのみ）。</p>"
    )


@app.post("/api/shares", status_code=201)
def create_share(body: ShareIn, authorization: str | None = Header(default=None)):
    user = current_user(authorization)
    if not user:
        raise HTTPException(status_code=401, detail="authentication_required")

    # 層1：既定は送り手と宛先だけ。「URL を知る者なら誰でも」「社員なら誰でも」は選べない
    visibility = body.visibility or "restricted"
    if visibility != "restricted":
        raise HTTPException(status_code=400, detail="visibility_not_allowed")

    # 層2：宛先を必ず決める（存在する利用者だけ。送り手自身は宛先に数えない）
    recipients = sorted({int(u) for u in (body.recipients or []) if int(u) != user["user_id"]})
    if not recipients:
        raise HTTPException(status_code=400, detail="recipients_required")

    # 層3：有効期限を必ず付ける
    minutes = DEFAULT_EXPIRES_MIN if body.expires_in_minutes is None else int(body.expires_in_minutes)
    if minutes < 1 or minutes > MAX_EXPIRES_MIN:
        raise HTTPException(status_code=400, detail="invalid_expiry")

    token = "lnk-" + secrets.token_hex(16)
    with db() as conn:
        known = {r[0] for r in conn.execute(
            "SELECT user_id FROM lab_users WHERE user_id = ANY(%s)", (recipients,)
        ).fetchall()}
        if known != set(recipients):
            raise HTTPException(status_code=400, detail="unknown_recipient")
        with conn.transaction():
            row = conn.execute(
                "INSERT INTO file_shares (share_token, owner_user_id, file_name, content, visibility, expires_at) "
                "VALUES (%s, %s, %s, %s, 'restricted', now() + make_interval(mins => %s)) RETURNING share_id, expires_at",
                (token, user["user_id"], body.file_name, body.content, minutes),
            ).fetchone()
            share_id = row[0]
            for uid in recipients:
                conn.execute(
                    "INSERT INTO share_recipients (share_id, user_id) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                    (share_id, uid),
                )
    return JSONResponse(
        {
            "share_id": share_id,
            "share_token": token,
            "url": f"/s/{token}",
            "visibility": "restricted",
            "expires_at": row[1].isoformat(),
            "recipients": recipients,
        },
        status_code=201,
        headers=NO_STORE,
    )


@app.get("/api/shares")
def list_my_shares(authorization: str | None = Header(default=None)):
    user = current_user(authorization)
    if not user:
        raise HTTPException(status_code=401, detail="authentication_required")
    with db() as conn:
        rows = conn.execute(
            "SELECT share_id, file_name, visibility, expires_at, revoked_at FROM file_shares "
            "WHERE owner_user_id = %s ORDER BY share_id",
            (user["user_id"],),
        ).fetchall()
    return JSONResponse(
        {
            "shares": [
                {
                    "share_id": r[0],
                    "file_name": r[1],
                    "visibility": r[2],
                    "expires_at": r[3].isoformat() if r[3] else None,
                    "revoked": r[4] is not None,
                }
                for r in rows
            ]
        },
        headers=NO_STORE,
    )


@app.delete("/api/shares/{share_id}")
def revoke_share(share_id: int, authorization: str | None = Header(default=None)):
    user = current_user(authorization)
    if not user:
        raise HTTPException(status_code=401, detail="authentication_required")
    with db() as conn:
        row = conn.execute(
            "UPDATE file_shares SET revoked_at = coalesce(revoked_at, now()) "
            "WHERE share_id = %s AND owner_user_id = %s RETURNING share_id",
            (share_id, user["user_id"]),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="not_found")
    return {"share_id": share_id, "revoked": True}


@app.get("/s/{share_token}")
def download(share_token: str, authorization: str | None = Header(default=None)):
    not_found = JSONResponse({"detail": "not_found"}, status_code=404, headers=NO_STORE)
    with db() as conn:
        row = conn.execute(
            "SELECT s.share_id, s.owner_user_id, s.file_name, s.content, "
            "       s.revoked_at IS NOT NULL AS revoked, "
            "       (s.expires_at IS NULL OR s.expires_at <= now()) AS expired "
            "FROM file_shares s WHERE s.share_token = %s",
            (share_token,),
        ).fetchone()
        share_id = row[0] if row else None

        # 層1：公開範囲の値（過去の public 行を含む）によらず、ログインしていない相手には返さない
        user = current_user(authorization)
        if not user:
            audit(conn, None, share_id, "denied_unauthenticated", 401)
            return JSONResponse({"detail": "authentication_required"}, status_code=401, headers=NO_STORE)

        if not row:
            audit(conn, user["user_id"], None, "denied_unknown_link", 404)
            return not_found
        _, owner_id, file_name, content, revoked, expired = row

        # 層2：URL を知っているだけでは足りない。送り手か宛先であること
        is_recipient = conn.execute(
            "SELECT 1 FROM share_recipients WHERE share_id = %s AND user_id = %s",
            (share_id, user["user_id"]),
        ).fetchone() is not None
        if user["user_id"] != owner_id and not is_recipient:
            audit(conn, user["user_id"], share_id, "denied_not_recipient", 404)
            return not_found

        # 層3：取り消し済み・期限切れは宛先にも返さない
        if revoked:
            audit(conn, user["user_id"], share_id, "denied_revoked", 404)
            return not_found
        if expired:
            audit(conn, user["user_id"], share_id, "denied_expired", 404)
            return not_found

        # 層4：許可した取得も記録する
        audit(conn, user["user_id"], share_id, "allowed", 200)

    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", file_name)
    return PlainTextResponse(
        content,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}"', **NO_STORE},
    )
