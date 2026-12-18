"""教材用の架空の「制御プログラム保管 API」（脆弱な構成。127.0.0.1 の演習環境専用）。

プロジェクトファイル（JSON）に、短い架空のラダー風・ST 風のプログラムを「ブロック」単位で保存する。
ブロックの一部はブロックパスワードで保護され、正規の「開く」経路（POST .../blocks/{name}/open）では
パスワードを照合する。

この構成には、教材として次の欠陥を意図的に残している（README の「事実と創作の境界」を参照）。
  層1：保護ブロックの本文が、プロジェクトファイルの中にそのまま（平文で）保存される
  層2：保護方式の版（security_version）を 1 にして保存・引き下げできる
  層3：プロジェクトファイルに完全性の値が無く、改ざん・削除・古いファイルの再取り込みを検知しない
  層4：プロジェクトファイルの取得・取り込みの経路が、ログインしていれば誰にでも開いている
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

SERVICE = "jusnity-block-vault-lab"
SEED_VERSION = "block-vault-v1"
FILE_FORMAT = "lab-block-project"
DATA_DIR = Path(os.environ.get("VAULT_DATA_DIR", "/app/data"))
PROJECTS_DIR = DATA_DIR / "projects"
ACL_DIR = DATA_DIR / "acl"

# デモ用の固定トークン（架空の利用者）。実運用の認証方式ではない。
USERS = {
    "tok_alice": "alice",  # 設計担当（プロジェクトの所有者。ブロックパスワードを知っている）
    "tok_bob": "bob",  # 保守担当（編集者。ブロックパスワードは知らない）
    "tok_carol": "carol",  # 別チーム（プロジェクトのメンバーではない）
    "tok_dave": "dave",  # 閲覧のみ（閲覧者）
}
ROLES = ("owner", "editor", "viewer")
SECURITY_VERSIONS = (1, 2)
PBKDF2_ITERATIONS = 120_000

PROJECT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{2,39}$")
BLOCK_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,31}$")
MAX_BODY = 8000
MAX_BLOCKS = 16

LOCK = threading.RLock()

SEED_PROJECT = {
    "project_id": "demo_line_a",
    "title": "架空の搬送ライン A（教材用）",
    "members": {"bob": "editor", "dave": "viewer"},
    "blocks": [
        {
            "name": "MAIN",
            "protected": False,
            "body": "(* 架空の搬送ライン A：メイン周期（教材用） *)\n"
            "IF StartPb AND NOT EStop THEN\n    ConvRun := TRUE;\nEND_IF;",
        },
        {
            "name": "TEMP_CTRL",
            "protected": True,
            "block_password": "lab-block-pass-2026",
            "body": "(* 教材用の架空ノウハウ LAB-KNOWHOW-4821 *)\n"
            "TempComp := RawTemp * 0.97 + 1.8;\nIF TempComp > 82.5 THEN HeaterOn := FALSE; END_IF;",
        },
        {
            "name": "SEQ_LADDER",
            "protected": True,
            "block_password": "lab-ladder-pass-2026",
            "body": "|--[ X0 ]--[/X1 ]------------( Y10 )--|  (* LAB-SEQ-7730 *)\n"
            "|--[ M5 ]--[ T3 ]-------------( Y11 )--|",
        },
    ],
}


def fail(status: int, detail: str):
    raise HTTPException(status_code=status, detail=detail)


# ---------------------------------------------------------------- 保存（ファイル）

def project_path(pid: str) -> Path:
    return PROJECTS_DIR / f"{pid}.json"


def acl_path(pid: str) -> Path:
    return ACL_DIR / f"{pid}.json"


def write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".{secrets.token_hex(4)}.tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def dump(doc: dict) -> bytes:
    return json.dumps(doc, ensure_ascii=False, indent=2).encode("utf-8")


def load_acl(pid: str) -> dict | None:
    p = acl_path(pid)
    if not p.exists():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def load_project(pid: str) -> dict:
    p = project_path(pid)
    if not p.exists():
        fail(404, "not_found")
    return json.loads(p.read_text(encoding="utf-8"))


def save_project(doc: dict) -> None:
    doc["revision"] = int(doc.get("revision", 0)) + 1
    write_atomic(project_path(doc["project_id"]), dump(doc))


# ---------------------------------------------------------------- ブロックパスワード

def hash_password(password: str) -> dict:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return {
        "alg": "pbkdf2_sha256",
        "iterations": PBKDF2_ITERATIONS,
        "salt": base64.b64encode(salt).decode(),
        "hash": base64.b64encode(digest).decode(),
    }


def check_password(stored: dict, password: str) -> bool:
    try:
        salt = base64.b64decode(stored["salt"])
        want = base64.b64decode(stored["hash"])
        iterations = int(stored["iterations"])
    except (KeyError, TypeError, ValueError):
        return False
    if not password or iterations < 1 or iterations > 1_000_000:
        return False
    got = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(got, want)


def protect_block(name: str, body: str, password: str) -> dict:
    # 欠陥（層1）：パスワードの照合用のハッシュは持つが、本文はそのまま保存する
    return {"name": name, "protected": True, "password": hash_password(password), "body": body}


def unlock_block(block: dict, password: str) -> str | None:
    if not check_password(block.get("password") or {}, password):
        return None
    return block.get("body", "")


# ---------------------------------------------------------------- 認証・権限

def current_user(authorization: str | None) -> str:
    if not authorization:
        fail(401, "authentication_required")
    scheme, _, token = authorization.partition(" ")
    token = token.strip()
    if scheme != "Bearer" or not token:
        fail(401, "authentication_required")
    for known, user in USERS.items():
        if hmac.compare_digest(known.encode("utf-8"), token.encode("utf-8")):
            return user
    fail(401, "authentication_required")


def role_of(pid: str, user: str) -> str | None:
    acl = load_acl(pid)
    if acl is None:
        return None
    if acl.get("owner") == user:
        return "owner"
    return (acl.get("members") or {}).get(user)


def require_member(pid: str, user: str, roles=ROLES) -> str:
    if not PROJECT_ID_RE.match(pid):
        fail(404, "not_found")
    role = role_of(pid, user)
    if role is None:
        fail(404, "not_found")
    if role not in roles:
        fail(403, "forbidden")
    return role


def require_file_access(pid: str, user: str) -> None:
    # 欠陥（層4）：ログインしていれば、メンバーでなくてもプロジェクトファイルを扱える
    if not PROJECT_ID_RE.match(pid) or not project_path(pid).exists():
        fail(404, "not_found")


# ---------------------------------------------------------------- 検証

def check_body(body) -> str:
    if not isinstance(body, str) or len(body) > MAX_BODY:
        fail(422, "invalid_body")
    return body


def check_new_password(pw) -> str:
    if not isinstance(pw, str) or not (8 <= len(pw) <= 128):
        fail(422, "invalid_block_password")
    return pw


def check_security_version(v) -> int:
    # 欠陥（層2）：保護方式の版 1 を受け入れる
    if isinstance(v, bool) or not isinstance(v, int) or v not in SECURITY_VERSIONS:
        fail(422, "invalid_security_version")
    return v


def validate_file_doc(doc, pid: str) -> dict:
    """取り込むプロジェクトファイルの形だけを確かめる（中身が正しいかは確かめない）。"""
    if not isinstance(doc, dict) or doc.get("format") != FILE_FORMAT or doc.get("project_id") != pid:
        fail(400, "invalid_project_file")
    check_security_version(doc.get("security_version"))
    if not isinstance(doc.get("title"), str) or not isinstance(doc.get("revision"), int):
        fail(400, "invalid_project_file")
    blocks = doc.get("blocks")
    if not isinstance(blocks, list) or not (1 <= len(blocks) <= MAX_BLOCKS):
        fail(400, "invalid_project_file")
    seen = set()
    for b in blocks:
        if not isinstance(b, dict) or not isinstance(b.get("name"), str) or not BLOCK_NAME_RE.match(b["name"]):
            fail(400, "invalid_project_file")
        if b["name"] in seen or not isinstance(b.get("protected"), bool):
            fail(400, "invalid_project_file")
        seen.add(b["name"])
        if not isinstance(b.get("body"), str) or len(b["body"]) > MAX_BODY:
            fail(400, "invalid_project_file")
        if b["protected"] and not isinstance(b.get("password"), dict):
            fail(400, "invalid_project_file")
    return doc


def find_block(doc: dict, name: str) -> dict:
    for b in doc.get("blocks", []):
        if b.get("name") == name:
            return b
    fail(404, "block_not_found")


def public_view(doc: dict, role: str) -> dict:
    return {
        "project_id": doc["project_id"],
        "title": doc["title"],
        "security_version": doc["security_version"],
        "revision": doc["revision"],
        "role": role,
        "blocks": [
            {"name": b["name"], "protected": b["protected"], **({} if b["protected"] else {"body": b["body"]})}
            for b in doc["blocks"]
        ],
    }


# ---------------------------------------------------------------- 作成（API と初期データで共通）

def create_project_record(owner: str, pid: str, title: str, security_version: int, members: dict, blocks: list) -> dict:
    if not PROJECT_ID_RE.match(pid):
        fail(422, "invalid_project_id")
    if not isinstance(title, str) or not (1 <= len(title) <= 120):
        fail(422, "invalid_title")
    check_security_version(security_version)
    if not isinstance(members, dict):
        fail(422, "invalid_members")
    for m, r in members.items():
        if m not in USERS.values() or m == owner or r not in ("editor", "viewer"):
            fail(422, "invalid_members")
    if not isinstance(blocks, list) or not (1 <= len(blocks) <= MAX_BLOCKS):
        fail(422, "invalid_blocks")
    stored, seen = [], set()
    for b in blocks:
        name = b.get("name") if isinstance(b, dict) else None
        if not isinstance(name, str) or not BLOCK_NAME_RE.match(name) or name in seen:
            fail(422, "invalid_block_name")
        seen.add(name)
        body = check_body(b.get("body", ""))
        if b.get("protected") is True:
            stored.append(protect_block(name, body, check_new_password(b.get("block_password"))))
        else:
            stored.append({"name": name, "protected": False, "body": body})
    with LOCK:
        if project_path(pid).exists() or acl_path(pid).exists():
            fail(409, "project_already_exists")
        doc = {
            "format": FILE_FORMAT,
            "project_id": pid,
            "title": title,
            "security_version": security_version,
            "revision": 0,
            "blocks": stored,
        }
        write_atomic(acl_path(pid), dump({"owner": owner, "members": members}))
        save_project(doc)
    return doc


def seed() -> None:
    PROJECTS_DIR.mkdir(parents=True, exist_ok=True)
    ACL_DIR.mkdir(parents=True, exist_ok=True)
    if project_path(SEED_PROJECT["project_id"]).exists():
        return
    create_project_record(
        "alice", SEED_PROJECT["project_id"], SEED_PROJECT["title"], 2,
        dict(SEED_PROJECT["members"]), [dict(b) for b in SEED_PROJECT["blocks"]],
    )


@asynccontextmanager
async def lifespan(_app: FastAPI):
    seed()
    yield


app = FastAPI(title="Lab block vault (vulnerable)", lifespan=lifespan)


@app.exception_handler(HTTPException)
async def http_error(_req: Request, exc: HTTPException):
    headers = {"WWW-Authenticate": "Bearer"} if exc.status_code == 401 else None
    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=headers)


# ---------------------------------------------------------------- API

class BlockIn(BaseModel):
    name: str
    body: str = ""
    protected: bool = False
    block_password: str | None = None


class ProjectIn(BaseModel):
    project_id: str
    title: str
    security_version: int = 2
    members: dict[str, str] = Field(default_factory=dict)
    blocks: list[BlockIn]


class ProjectPatch(BaseModel):
    title: str | None = None
    security_version: int | None = None


class OpenIn(BaseModel):
    block_password: str = ""


class BlockUpdate(BaseModel):
    body: str
    block_password: str = ""
    new_block_password: str | None = None


@app.get("/ready")
def ready():
    if not project_path(SEED_PROJECT["project_id"]).exists():
        return JSONResponse({"service": SERVICE, "seed": None}, status_code=503)
    return {"service": SERVICE, "seed": SEED_VERSION}


@app.get("/api/projects")
def list_projects(authorization: str | None = Header(default=None)):
    user = current_user(authorization)
    out = []
    for p in sorted(ACL_DIR.glob("*.json")):
        pid = p.stem
        role = role_of(pid, user)
        if role:
            out.append({"project_id": pid, "role": role})
    return {"projects": out}


@app.post("/api/projects", status_code=201)
def create_project(req: ProjectIn, authorization: str | None = Header(default=None)):
    user = current_user(authorization)
    doc = create_project_record(
        user, req.project_id, req.title, req.security_version, req.members,
        [b.model_dump() for b in req.blocks],
    )
    return {"project_id": doc["project_id"], "security_version": doc["security_version"], "revision": doc["revision"]}


@app.get("/api/projects/{pid}")
def get_project(pid: str, authorization: str | None = Header(default=None)):
    user = current_user(authorization)
    role = require_member(pid, user)
    with LOCK:
        return public_view(load_project(pid), role)


@app.patch("/api/projects/{pid}")
def patch_project(pid: str, req: ProjectPatch, authorization: str | None = Header(default=None)):
    user = current_user(authorization)
    role = require_member(pid, user, ("owner", "editor"))
    with LOCK:
        doc = load_project(pid)
        if req.title is not None:
            if not (1 <= len(req.title) <= 120):
                fail(422, "invalid_title")
            doc["title"] = req.title
        if req.security_version is not None:
            doc["security_version"] = check_security_version(req.security_version)
        save_project(doc)
        return public_view(doc, role)


@app.post("/api/projects/{pid}/blocks/{name}/open")
def open_block(pid: str, name: str, req: OpenIn, authorization: str | None = Header(default=None)):
    """正規の経路：ブロックパスワードを照合してから本文を返す。"""
    user = current_user(authorization)
    require_member(pid, user)
    with LOCK:
        block = find_block(load_project(pid), name)
    if not block["protected"]:
        return {"name": name, "body": block["body"]}
    body = unlock_block(block, req.block_password)
    if body is None:
        fail(403, "block_password_mismatch")
    return {"name": name, "body": body}


@app.put("/api/projects/{pid}/blocks/{name}")
def update_block(pid: str, name: str, req: BlockUpdate, authorization: str | None = Header(default=None)):
    user = current_user(authorization)
    require_member(pid, user, ("owner", "editor"))
    body = check_body(req.body)
    with LOCK:
        doc = load_project(pid)
        block = find_block(doc, name)
        if block["protected"]:
            if unlock_block(block, req.block_password) is None:
                fail(403, "block_password_mismatch")
            new_pw = req.block_password if req.new_block_password is None else check_new_password(req.new_block_password)
            block.clear()
            block.update(protect_block(name, body, new_pw))
        else:
            if req.new_block_password is not None:
                fail(422, "block_not_protected")
            block["body"] = body
        save_project(doc)
        return {"name": name, "protected": block["protected"], "revision": doc["revision"]}


@app.get("/api/projects/{pid}/file")
def export_file(pid: str, authorization: str | None = Header(default=None)):
    """プロジェクトファイルをそのまま返す（保守担当との受け渡しなどに使う）。"""
    user = current_user(authorization)
    require_file_access(pid, user)
    with LOCK:
        data = project_path(pid).read_bytes()
    return Response(content=data, media_type="application/json")


@app.put("/api/projects/{pid}/file")
async def import_file(pid: str, request: Request, authorization: str | None = Header(default=None)):
    """プロジェクトファイルを取り込んで、保存済みの内容を置き換える。"""
    user = current_user(authorization)
    require_file_access(pid, user)
    raw = await request.body()
    if len(raw) > 512_000:
        fail(413, "project_file_too_large")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        fail(400, "invalid_project_file")
    validate_file_doc(doc, pid)
    with LOCK:
        current = load_project(pid)
        # 欠陥（層3）：完全性の値も、どの版を元にしたファイルかも確かめずに置き換える
        doc["revision"] = int(current.get("revision", 0))
        save_project(doc)
    return {"project_id": pid, "revision": doc["revision"], "security_version": doc["security_version"]}
