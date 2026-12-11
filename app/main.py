"""教材用の境界セキュリティ機器（ファイアウォール/SSL-VPN 機器）を模した管理API。

- WAN 側（インターネット相当）には SSL-VPN ポータル `/vpn/` だけを出す（gateway の許可リストに加え、アプリでも `X-Lab-Plane` を検証）
- 管理LAN 側には管理API `/mgmt/` を出す
- 管理者アカウントは edge.edge_admins に保存する（トークンは SHA-256 のみ保存）

このファイルは `solution` ブランチ（多層修正済み）です。実在の製品・脆弱性を再現したものではありません。
"""
import hashlib
import logging
import os
import re
from typing import Literal, Optional

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

SERVICE = "jusnity-edge-appliance-lab"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]

# [層1] 認証を免除する管理APIは置かない。保守連携用の旧API（legacy/admin-sync）は削除した。
USERNAME_RE = re.compile(r"^[a-z0-9_]{3,32}$")

logger = logging.getLogger("lab_edge")
app = FastAPI(title="Lab Edge Appliance Demo", docs_url=None, redoc_url=None, openapi_url=None)


class AdminCreate(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    profile: Literal["super_admin", "read_only"] = "read_only"
    api_token: str = Field(min_length=16, max_length=128)


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def record_audit(actor_admin: Optional[str], action: str, target_ref: str, decision: str) -> None:
    """[層3] 管理操作の許可・拒否を追記する。トークン・パスワード・リクエスト本文は書かない。"""
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "INSERT INTO edge.mgmt_audit_events (actor_admin, action, target_ref, decision) VALUES (%s, %s, %s, %s)",
            (actor_admin, action, target_ref[:160], decision),
        )


def authenticate_admin(authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 128:
        return None
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT admin_id, username, profile FROM edge.edge_admins WHERE token_sha256 = %s",
            (sha256_hex(token),),
        )
        return cur.fetchone()


@app.middleware("http")
async def mgmt_auth(request: Request, call_next):
    # [層1/層2] /mgmt/ 配下は管理LANプレーン（X-Lab-Plane: admin）かつ管理者認証を必須にする
    path = request.url.path
    if path.lower().startswith("/mgmt"):
        if request.headers.get("x-lab-plane") != "admin":
            await run_in_threadpool(
                record_audit, None, "mgmt_request", f"{request.method} {path}", "denied_wrong_plane"
            )
            return JSONResponse(
                status_code=403,
                content={"detail": "management_plane_required"},
                headers={"Cache-Control": "no-store"},
            )
        admin = await run_in_threadpool(authenticate_admin, request.headers.get("authorization"))
        if admin is None:
            await run_in_threadpool(
                record_audit, None, "mgmt_request", f"{request.method} {path}", "denied_unauthenticated"
            )
            return JSONResponse(
                status_code=401,
                content={"detail": "authentication_required"},
                headers={"Cache-Control": "no-store"},
            )
        request.state.admin = admin
    response = await call_next(request)
    if path.lower().startswith("/mgmt"):
        if not getattr(request.state, "audited", False) and response.status_code < 500:
            actor = request.state.admin["username"]
            decision = f"denied_http_{response.status_code}" if response.status_code >= 400 else "allowed"
            await run_in_threadpool(
                record_audit, actor, "mgmt_request", f"{request.method} {path}", decision
            )
        response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT 1 AS ok")
        ok = cur.fetchone()["ok"] == 1
    return {"service": SERVICE, "variant": VARIANT, "db": ok}


@app.get("/vpn/portal")
def vpn_portal():
    return {"portal": "lab-edge-vpn", "status": "available", "message": "SSL-VPN ポータル（教材用のダミー画面）"}


@app.get("/mgmt/api/admins")
def list_admins(request: Request):
    admin = request.state.admin
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT username, profile, created_via FROM edge.edge_admins ORDER BY admin_id")
        rows = cur.fetchall()
    record_audit(admin["username"], "admin_list", "admins", "allowed")
    request.state.audited = True
    return {"admins": rows}


@app.post("/mgmt/api/admins")
def create_admin(request: Request, body: AdminCreate):
    admin = request.state.admin
    target = f"admin:{body.username}"
    if admin["profile"] != "super_admin":
        record_audit(admin["username"], "admin_create", target, "denied_forbidden")
        request.state.audited = True
        return JSONResponse(status_code=403, content={"detail": "super_admin_required"})
    if not USERNAME_RE.match(body.username):
        record_audit(admin["username"], "admin_create", "admin:<invalid>", "denied_invalid")
        request.state.audited = True
        return JSONResponse(status_code=422, content={"detail": "invalid_username"})
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO edge.edge_admins (username, profile, token_sha256, created_via) VALUES (%s, %s, %s, %s)",
                (body.username, body.profile, sha256_hex(body.api_token), "mgmt_api"),
            )
    except psycopg.errors.UniqueViolation:
        record_audit(admin["username"], "admin_create", target, "denied_conflict")
        request.state.audited = True
        return JSONResponse(status_code=409, content={"detail": "username_exists"})
    record_audit(admin["username"], "admin_create", target, "allowed")
    request.state.audited = True
    return JSONResponse(status_code=201, content={"created": body.username, "profile": body.profile})
