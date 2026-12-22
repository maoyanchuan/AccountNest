import json
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pyotp
from cryptography.fernet import Fernet, InvalidToken
from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from itsdangerous import BadSignature, URLSafeSerializer
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("ACCOUNTNEST_DB", BASE_DIR / "data" / "accountnest.db"))
APP_PASSWORD = os.getenv("ACCOUNTNEST_PASSWORD", "change-me-now")
APP_SECRET = os.getenv("ACCOUNTNEST_SECRET", "change-me-secret")
FERNET_KEY = os.getenv("ACCOUNTNEST_FERNET_KEY")
if not FERNET_KEY:
    # Stable development key. Production deployments should set the env var.
    FERNET_KEY = Fernet.generate_key().decode()
fernet = Fernet(FERNET_KEY.encode())
serializer = URLSafeSerializer(APP_SECRET, salt="accountnest-session")

app = FastAPI(title="AccountNest", version="0.1.0")
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")


def db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """CREATE TABLE IF NOT EXISTS accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            email TEXT NOT NULL DEFAULT '',
            password TEXT NOT NULL DEFAULT '',
            totp_secret TEXT NOT NULL DEFAULT '',
            recovery_email TEXT NOT NULL DEFAULT '',
            mail_service_url TEXT NOT NULL DEFAULT '',
            proxy_ip TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'active',
            tags TEXT NOT NULL DEFAULT '',
            extra_json TEXT NOT NULL DEFAULT '{}',
            raw_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )"""
    )
    conn.commit()
    return conn


def enc(value: str) -> str:
    return fernet.encrypt((value or "").encode()).decode()


def dec(value: str) -> str:
    try:
        return fernet.decrypt(value.encode()).decode()
    except (InvalidToken, AttributeError):
        return ""


def normalize_totp_secret(value: str) -> str:
    value = (value or "").strip()
    if value.lower().startswith("otpauth://"):
        try:
            return pyotp.parse_uri(value).secret
        except Exception:
            return value
    return value


def authenticated(request: Request):
    token = request.cookies.get("accountnest_session")
    if not token:
        raise HTTPException(status_code=401, detail="登录已过期")
    try:
        serializer.loads(token)
    except BadSignature:
        raise HTTPException(status_code=401, detail="登录已过期")


class Login(BaseModel):
    password: str


class AccountIn(BaseModel):
    title: str = Field(min_length=1)
    email: str = ""
    password: str = ""
    totp_secret: str = ""
    recovery_email: str = ""
    mail_service_url: str = ""
    proxy_ip: str = ""
    status: str = "active"
    tags: str = ""
    extra: dict = {}
    raw: dict = {}


@app.get("/")
def index():
    return FileResponse(BASE_DIR / "static" / "index.html")


@app.get("/api/health")
def health():
    return {"ok": True, "version": app.version}


@app.post("/api/login")
def login(payload: Login):
    if not secrets.compare_digest(payload.password, APP_PASSWORD):
        raise HTTPException(status_code=401, detail="密码错误")
    response = JSONResponse({"ok": True})
    response.set_cookie("accountnest_session", serializer.dumps({"ok": True}), httponly=True, samesite="strict")
    return response


@app.post("/api/logout")
def logout():
    response = JSONResponse({"ok": True})
    response.delete_cookie("accountnest_session")
    return response


def account_dict(row: sqlite3.Row, reveal: bool = False):
    data = {
        "id": row["id"], "title": row["title"], "email": row["email"],
        "status": row["status"], "tags": row["tags"],
        "has_password": bool(row["password"]), "has_totp": bool(row["totp_secret"]),
        "has_recovery_email": bool(row["recovery_email"]), "has_mail_service": bool(row["mail_service_url"]),
        "has_proxy_ip": bool(row["proxy_ip"]), "extra": json.loads(row["extra_json"] or "{}"),
        "updated_at": row["updated_at"],
    }
    if reveal:
        secret = normalize_totp_secret(dec(row["totp_secret"]))
        data.update({
            "password": dec(row["password"]), "totp_secret": secret,
            "totp_code": pyotp.TOTP(secret).now() if secret else "",
            "recovery_email": dec(row["recovery_email"]),
            "mail_service_url": dec(row["mail_service_url"]), "proxy_ip": dec(row["proxy_ip"]),
            "raw": json.loads(row["raw_json"] or "{}"),
        })
    return data


@app.get("/api/accounts")
def list_accounts(request: Request):
    authenticated(request)
    with db() as conn:
        rows = conn.execute("SELECT * FROM accounts ORDER BY id DESC").fetchall()
    return [account_dict(row) for row in rows]


@app.get("/api/accounts/{account_id}")
def get_account(account_id: int, request: Request):
    authenticated(request)
    with db() as conn:
        row = conn.execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="账号不存在")
    return account_dict(row, reveal=True)


def save_account(payload: AccountIn, account_id: int | None = None):
    now = datetime.now(timezone.utc).isoformat()
    values = (payload.title, payload.email, enc(payload.password), enc(payload.totp_secret), enc(payload.recovery_email), enc(payload.mail_service_url), enc(payload.proxy_ip), payload.status, payload.tags, json.dumps(payload.extra, ensure_ascii=False), json.dumps(payload.raw, ensure_ascii=False), now)
    with db() as conn:
        if account_id is None:
            cur = conn.execute("INSERT INTO accounts (title,email,password,totp_secret,recovery_email,mail_service_url,proxy_ip,status,tags,extra_json,raw_json,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", values + (now,))
            account_id = cur.lastrowid
        else:
            if not conn.execute("SELECT 1 FROM accounts WHERE id=?", (account_id,)).fetchone():
                raise HTTPException(status_code=404, detail="账号不存在")
            conn.execute("UPDATE accounts SET title=?,email=?,password=?,totp_secret=?,recovery_email=?,mail_service_url=?,proxy_ip=?,status=?,tags=?,extra_json=?,raw_json=?,updated_at=? WHERE id=?", values + (account_id,))
    return {"id": account_id}


@app.post("/api/accounts")
def create_account(payload: AccountIn, request: Request):
    authenticated(request)
    return save_account(payload)


@app.put("/api/accounts/{account_id}")
def update_account(account_id: int, payload: AccountIn, request: Request):
    authenticated(request)
    return save_account(payload, account_id)


@app.delete("/api/accounts/{account_id}")
def delete_account(account_id: int, request: Request):
    authenticated(request)
    with db() as conn:
        conn.execute("DELETE FROM accounts WHERE id=?", (account_id,))
    return {"ok": True}


@app.get("/api/export")
def export_accounts(request: Request):
    authenticated(request)
    with db() as conn:
        rows = conn.execute("SELECT * FROM accounts ORDER BY id").fetchall()
    return {"format": "accountnest.v1", "exported_at": datetime.now(timezone.utc).isoformat(), "accounts": [account_dict(row, reveal=True) for row in rows]}


@app.post("/api/import")
def import_accounts(request: Request, payload: Any = Body(...)):
    authenticated(request)
    items = payload.get("accounts", []) if isinstance(payload, dict) else payload
    if not isinstance(items, list):
        raise HTTPException(status_code=400, detail="JSON 中没有 accounts 数组")
    count = 0
    for item in items:
        if not isinstance(item, dict):
            continue
        credentials = item.get("credentials") if isinstance(item.get("credentials"), dict) else item
        email = credentials.get("email", item.get("email", ""))
        payload_obj = AccountIn(title=item.get("title") or email or f"Imported {count+1}", email=email, password=credentials.get("password", item.get("password", "")), totp_secret=credentials.get("totp_secret", item.get("totp_secret", item.get("totp", ""))), recovery_email=item.get("recovery_email", ""), mail_service_url=item.get("mail_service_url", item.get("mail_service", "")), proxy_ip=item.get("proxy_ip", item.get("proxy", "")), status=item.get("status", "active"), tags=item.get("tags", ""), extra=item.get("extra", {}), raw=item)
        save_account(payload_obj)
        count += 1
    return {"imported": count}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "8080")))
