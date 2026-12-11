"""教材用の模擬ファイル転送サービス（main：脆弱性のある構成）。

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
VARIANT = "vulnerable-main"

app = FastAPI(title="lab file transfer (vulnerable main)")


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


def current_user(authorization: str | None):
    if not authorization:
        return None
    scheme, _, key = authorization.partition(" ")
    if scheme.lower() != "bearer" or not key.strip():
        return None
    with db() as conn:
        row = conn.execute(
            "SELECT user_id, display_name FROM lab_users WHERE api_key = %s", (key.strip(),)
        ).fetchone()
    if not row:
        return None
    return {"user_id": row[0], "display_name": row[1]}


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

    # 設定の既定値が「URL を知る者なら誰でも」になっている（教材用の仮定）
    visibility = body.visibility or "public"
    if visibility not in ("public", "internal"):
        raise HTTPException(status_code=400, detail="unknown_visibility")

    token = "lnk-" + secrets.token_hex(16)
    with db() as conn:
        with conn.transaction():
            if body.expires_in_minutes is None:
                row = conn.execute(
                    "INSERT INTO file_shares (share_token, owner_user_id, file_name, content, visibility) "
                    "VALUES (%s, %s, %s, %s, %s) RETURNING share_id, expires_at",
                    (token, user["user_id"], body.file_name, body.content, visibility),
                ).fetchone()
            else:
                row = conn.execute(
                    "INSERT INTO file_shares (share_token, owner_user_id, file_name, content, visibility, expires_at) "
                    "VALUES (%s, %s, %s, %s, %s, now() + make_interval(mins => %s)) RETURNING share_id, expires_at",
                    (token, user["user_id"], body.file_name, body.content, visibility, int(body.expires_in_minutes)),
                ).fetchone()
            share_id = row[0]
            # 宛先は記録するだけ（取得の判定には使わない）
            for uid in body.recipients or []:
                conn.execute(
                    "INSERT INTO share_recipients (share_id, user_id) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                    (share_id, int(uid)),
                )
    return {
        "share_id": share_id,
        "share_token": token,
        "url": f"/s/{token}",
        "visibility": visibility,
        "expires_at": row[1].isoformat() if row[1] else None,
        "recipients": body.recipients or [],
    }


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
    return {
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
    }


@app.delete("/api/shares/{share_id}")
def revoke_share(share_id: int, authorization: str | None = Header(default=None)):
    user = current_user(authorization)
    if not user:
        raise HTTPException(status_code=401, detail="authentication_required")
    with db() as conn:
        row = conn.execute(
            "UPDATE file_shares SET revoked_at = now() WHERE share_id = %s AND owner_user_id = %s RETURNING share_id",
            (share_id, user["user_id"]),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="not_found")
    # 取り消しは記録されるが、ダウンロード側はこの記録を見ていない
    return {"share_id": share_id, "revoked": True}


@app.get("/s/{share_token}")
def download(share_token: str, authorization: str | None = Header(default=None)):
    with db() as conn:
        row = conn.execute(
            "SELECT share_id, file_name, content, visibility FROM file_shares WHERE share_token = %s",
            (share_token,),
        ).fetchone()
    if not row:
        return JSONResponse({"detail": "not_found"}, status_code=404)
    share_id, file_name, content, visibility = row

    # public：URL を知る者なら誰でも取得できる
    if visibility != "public":
        # internal：ログインしていれば宛先かどうかを確かめずに渡す
        if not current_user(authorization):
            return JSONResponse({"detail": "authentication_required"}, status_code=401)

    # 有効期限・取り消し・宛先は確かめない。取得の記録も残さない
    return PlainTextResponse(
        content,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{re.sub(r"[^A-Za-z0-9._-]", "_", file_name)}"'},
    )
