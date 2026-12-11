"""教材用の境界セキュリティ機器（ファイアウォール/SSL-VPN 機器）を模した管理API。

- WAN 側（インターネット相当）には SSL-VPN ポータル `/vpn/` を出す
- 管理LAN 側には管理API `/mgmt/` を出す
- 管理者アカウントは edge.edge_admins に保存する（トークンは SHA-256 のみ保存）

このファイルは `main` ブランチ（脆弱構成）です。実在の製品・脆弱性を再現したものではありません。
"""
import hashlib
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
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]

# 保守ベンダーとの設定同期に使っていた旧API。
# 「連携元で認証済み」という前提で管理APIの認証チェックから除外している（脆弱性）。
AUTH_EXEMPT_PREFIXES = ("/mgmt/api/legacy/",)

USERNAME_RE = re.compile(r"^[a-z0-9_]{3,32}$")

app = FastAPI(title="Lab Edge Appliance Demo")


class AdminCreate(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    profile: Literal["super_admin", "read_only"] = "super_admin"
    api_token: str = Field(min_length=16, max_length=128)


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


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
    path = request.url.path
    if path.startswith("/mgmt/") and not path.startswith(AUTH_EXEMPT_PREFIXES):
        admin = await run_in_threadpool(authenticate_admin, request.headers.get("authorization"))
        if admin is None:
            return JSONResponse(status_code=401, content={"detail": "authentication_required"})
        request.state.admin = admin
    return await call_next(request)


def insert_admin(body: AdminCreate, created_via: str) -> JSONResponse:
    if not USERNAME_RE.match(body.username):
        return JSONResponse(status_code=422, content={"detail": "invalid_username"})
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO edge.edge_admins (username, profile, token_sha256, created_via) VALUES (%s, %s, %s, %s)",
                (body.username, body.profile, sha256_hex(body.api_token), created_via),
            )
    except psycopg.errors.UniqueViolation:
        return JSONResponse(status_code=409, content={"detail": "username_exists"})
    return JSONResponse(status_code=201, content={"created": body.username, "profile": body.profile})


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
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT username, profile, created_via FROM edge.edge_admins ORDER BY admin_id")
        rows = cur.fetchall()
    return {"admins": rows}


@app.post("/mgmt/api/admins")
def create_admin(request: Request, body: AdminCreate):
    admin = request.state.admin
    if admin["profile"] != "super_admin":
        return JSONResponse(status_code=403, content={"detail": "super_admin_required"})
    return insert_admin(body, "mgmt_api")


@app.post("/mgmt/api/legacy/admin-sync")
def legacy_admin_sync(body: AdminCreate):
    # 保守連携の旧API：呼び出し元の確認をせず、そのまま管理者アカウントを作成する
    return insert_admin(body, "legacy_sync")
