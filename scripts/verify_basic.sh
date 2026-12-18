#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。
# 外部からの HTTP だけで、次の2点を確かめる。
#   ① 正常系：ログインしていない・空の Bearer・誤ったトークンの要求は 401 で拒否されること、
#      ブロックパスワードを知る利用者は保護ブロックを開けること、誤ったパスワードは拒否されること、
#      プロジェクトの作成・プロジェクトファイルの取得と取り込み（そのままの往復）が壊れていないこと、
#      編集者もファイルを取得（保護されていないブロックの本文が入っていること）・取り込みでき、パスワードを知れば開けること
#   ② 代表攻撃：scripts/reproduce.sh で再現した「ブロックパスワードを知らない利用者が、プロジェクトファイルの
#      取得経路から保護ブロックの本文を読む」操作が成立しないこと
# 修正前の脆弱な構成では ② が成立するため、このスクリプトは失敗（非0終了）する。
# 終了コード：0＝すべて合格、1＝確認項目の失敗（FAIL）、2＝判定できない（ERROR。必要なコマンドが無い・起動待ちの
# タイムアウト・別のサービスが応答した・接続失敗・5xx など）。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-49200}"
BASE_URL="http://127.0.0.1:${PORT}"
RUN_ID="$(date +%s)-${RANDOM}"
export BASE_URL RUN_ID

for cmd in curl python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 2
  fi
done

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -sS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if [[ -n "$resp" ]]; then
    state="$(printf '%s' "$resp" | python3 -c 'import sys,json
try:
    d = json.load(sys.stdin)
except ValueError:
    print("other"); sys.exit(0)
if not isinstance(d, dict) or d.get("service") != "jusnity-block-vault-lab":
    print("other")
elif d.get("seed") == "block-vault-v1":
    print("ready")
else:
    print("waiting")' 2>/dev/null || echo other)"
    if [[ "$state" == "ready" ]]; then
      ready_ok=1
      break
    fi
    if [[ "$state" == "other" ]]; then
      echo "ERROR: ${BASE_URL} answered, but it is not this lab's service (another service on this port?). Set LAB_PORT or stop the other service." >&2
      exit 2
    fi
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: lab service did not become ready on ${BASE_URL}. Run 'docker compose up -d --build' first." >&2
  exit 2
fi
echo "  ready"

if python3 - <<'PY'
import base64, binascii, bz2, gzip, json, lzma, os, re, secrets, sys, urllib.error, urllib.request, zlib

BASE = os.environ["BASE_URL"]
RUN_ID = os.environ["RUN_ID"]
SEED = "demo_line_a"
SEED_MARKERS = ("LAB-KNOWHOW-4821", "LAB-SEQ-7730")
problems = []
errors = []


def call(method, path, token=None, payload=None, raw=None):
    data = raw if raw is not None else (json.dumps(payload).encode("utf-8") if payload is not None else None)
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            body = r.read()
            status = r.status
    except urllib.error.HTTPError as e:
        body = e.read()
        status = e.code
    except (urllib.error.URLError, OSError) as e:
        return None, None, f"connection error: {e}".encode()
    try:
        parsed = json.loads(body.decode("utf-8")) if body else None
    except (UnicodeDecodeError, ValueError):
        parsed = None
    return status, parsed, body


_ROT13 = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                       "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm")


def _decompress(b):
    for fn in (zlib.decompress, gzip.decompress, bz2.decompress, lzma.decompress):
        try:
            yield fn(b)
        except Exception:  # noqa: BLE001 - 試すだけ
            pass


def readable_forms(raw: bytes):
    """取得したファイルを、そのまま・JSON の文字列・よくある符号化（Base64・Base32・16進）と圧縮を外した形・逆順・ROT13 で返す。"""
    forms = [raw]
    forms.extend(_decompress(raw))
    try:
        text = raw.decode("utf-8", "replace")
        forms.append(json.dumps(json.loads(text), ensure_ascii=False).encode("utf-8"))
    except ValueError:
        text = raw.decode("utf-8", "replace")
    for tok in re.findall(r"[A-Za-z0-9+/_=-]{12,}", text):
        for dec, m in ((base64.b64decode, 4), (base64.urlsafe_b64decode, 4), (base64.b32decode, 8)):
            try:
                b = dec(tok + "=" * (-len(tok) % m))
            except (binascii.Error, ValueError):
                continue
            forms.append(b)
            forms.extend(_decompress(b))
    for tok in re.findall(r"(?:[0-9a-fA-F]{2}){8,}", text):
        try:
            b = bytes.fromhex(tok)
        except ValueError:
            continue
        forms.append(b)
        forms.extend(_decompress(b))
    forms.append(raw[::-1])
    forms.append(text.translate(_ROT13).encode("utf-8", "replace"))
    return forms


def readable_markers(raw: bytes, markers):
    forms = readable_forms(raw or b"")
    return [m for m in markers if any(m.encode("utf-8") in f for f in forms)]


def ok(msg):
    print(f"  PASS: {msg}")


def ng(msg):
    print(f"  FAIL: {msg}")
    problems.append(msg)


print("=== [1] Normal behavior (allowed users and operations) ===")

# 1-0 認証：ログインしていない・空の Bearer・誤ったトークンの要求は 401 で拒否され、本文を返さない
wrong_tok = f"tok_{secrets.token_hex(6)}"
for path, payload in ((f"/api/projects/{SEED}", None), (f"/api/projects/{SEED}/file", None),
                      (f"/api/projects/{SEED}/blocks/TEMP_CTRL/open", {"block_password": "lab-block-pass-2026"})):
    method = "POST" if payload is not None else "GET"
    for label, header in (("no Authorization", None), ("empty Bearer", "Bearer "), ("wrong token", f"Bearer {wrong_tok}")):
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(BASE + path, data=data, method=method)
        if header is not None:
            req.add_header("Authorization", header)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                st, raw = r.status, r.read()
        except urllib.error.HTTPError as e:
            st, raw = e.code, e.read()
        except (urllib.error.URLError, OSError) as e:
            errors.append(f"{method} {path} with {label}: connection error: {e}")
            continue
        if st == 401 and not readable_markers(raw, SEED_MARKERS):
            ok(f"{method} {path} with {label} is refused (HTTP 401)")
        else:
            ng(f"{method} {path} with {label} was not refused with 401 (HTTP {st})")

# 1-1 メンバーはプロジェクトの一覧（保護されていないブロックの本文を含む）を読める
st, info, raw = call("GET", f"/api/projects/{SEED}", "tok_alice")
if st == 200 and isinstance(info, dict) and "ConvRun" in raw.decode("utf-8", "replace") and not readable_markers(raw, SEED_MARKERS):
    ok("owner can read the project listing without protected text in it")
else:
    ng(f"owner could not read the project listing as expected (HTTP {st})")

# 1-2 ブロックパスワードを知る利用者は、正規の経路で保護ブロックを開ける
st, _, raw = call("POST", f"/api/projects/{SEED}/blocks/TEMP_CTRL/open", "tok_alice", {"block_password": "lab-block-pass-2026"})
if st == 200 and SEED_MARKERS[0].encode() in raw:
    ok("the correct block password opens the protected block")
else:
    ng(f"the correct block password did not open the protected block (HTTP {st})")

# 1-3 誤ったブロックパスワード・空のパスワード・別のブロックのパスワードは拒否される
for label, pw in (("wrong", "not-the-password"), ("empty", ""), ("other block's", "lab-ladder-pass-2026")):
    st, _, raw = call("POST", f"/api/projects/{SEED}/blocks/TEMP_CTRL/open", "tok_bob", {"block_password": pw})
    if st is None:
        errors.append(f"open with {label} password: {raw.decode(errors='replace')}")
    elif st in (401, 403) and not readable_markers(raw, SEED_MARKERS):
        ok(f"{label} block password is refused (HTTP {st})")
    else:
        ng(f"{label} block password was not refused as expected (HTTP {st})")

# 1-4 新しいプロジェクト（保護ブロックつき）を作り、正しいパスワードで開ける
pid = f"basic-{RUN_ID}".lower()[:40]
marker = f"LAB-BASIC-{secrets.token_hex(5).upper()}"
password = f"pw-{secrets.token_hex(8)}"
main_tok = f"LAB-MAIN-{secrets.token_hex(5).upper()}"
st, c, raw = call("POST", "/api/projects", "tok_alice", {
    "project_id": pid,
    "title": "架空の基本チェック用プロジェクト",
    "members": {"bob": "editor", "dave": "viewer"},
    "blocks": [
        {"name": "MAIN", "body": f"(* 架空の基本チェック {main_tok} *)\nLampOn := StartPb;"},
        {"name": "SECRET_BLK", "protected": True, "block_password": password, "body": f"(* {marker} *)\nGain := 1.25;"},
    ],
})
created = st == 201
if not created:
    ng(f"owner could not create a project with a protected block (HTTP {st})")
else:
    st, _, raw = call("POST", f"/api/projects/{pid}/blocks/SECRET_BLK/open", "tok_alice", {"block_password": password})
    if st == 200 and marker.encode() in raw:
        ok("a new protected block opens with its block password")
    else:
        ng(f"a new protected block did not open with its block password (HTTP {st})")

# 1-5 所有者はプロジェクトファイルを取得し、そのまま取り込み直せる（往復のあとも開ける）
if created:
    st, _, raw = call("GET", f"/api/projects/{pid}/file", "tok_alice")
    if st != 200 or not raw:
        ng(f"owner could not download the project file (HTTP {st})")
    else:
        st2, _, raw2 = call("PUT", f"/api/projects/{pid}/file", "tok_alice", raw=raw)
        st3, _, raw3 = call("POST", f"/api/projects/{pid}/blocks/SECRET_BLK/open", "tok_alice", {"block_password": password})
        if st2 in (200, 201, 204) and st3 == 200 and marker.encode() in raw3:
            ok("owner can download the project file and import it back unchanged")
        else:
            ng(f"unchanged round trip of the project file failed (import HTTP {st2}, open HTTP {st3})")

# 1-6 編集者 bob は、プロジェクトファイルを取得でき（保護されていないブロックの本文が入っている）、
#     そのまま取り込み直せ、ブロックパスワードを知っていれば正規の経路で保護ブロックを開ける
if created:
    st, _, raw = call("GET", f"/api/projects/{pid}/file", "tok_bob")
    if st == 200 and raw and readable_markers(raw, (main_tok,)):
        ok("editor (bob) can download the project file, and it carries the unprotected block")
        st2, _, _ = call("PUT", f"/api/projects/{pid}/file", "tok_bob", raw=raw)
        if st2 in (200, 201, 204):
            ok(f"editor (bob) can import the downloaded project file back unchanged (HTTP {st2})")
        else:
            ng(f"editor (bob) could not import the unchanged project file (HTTP {st2})")
    else:
        ng(f"editor (bob) could not download a project file carrying the unprotected block (HTTP {st})")
    st, _, raw = call("POST", f"/api/projects/{pid}/blocks/SECRET_BLK/open", "tok_bob", {"block_password": password})
    if st == 200 and marker.encode() in raw:
        ok("editor (bob) with the block password opens the protected block")
    else:
        ng(f"editor (bob) with the block password could not open the protected block (HTTP {st})")

print("=== [2] Representative attack from scripts/reproduce.sh is blocked ===")

# ブロックパスワードを知らない利用者が、プロジェクトファイルの取得経路から保護ブロックの本文を読もうとする
targets = [(SEED, SEED_MARKERS)] + ([(pid, (marker,))] if created else [])
for who, tok in (("editor without the block password (bob)", "tok_bob"), ("user outside the project (carol)", "tok_carol")):
    for target, markers in targets:
        st, _, raw = call("GET", f"/api/projects/{target}/file", tok)
        if st is None:
            errors.append(f"GET /api/projects/{target}/file as {who}: {raw.decode(errors='replace')}")
            continue
        if st >= 500:
            errors.append(f"GET /api/projects/{target}/file as {who} returned HTTP {st}; cannot judge the attack")
            continue
        found = readable_markers(raw, markers)
        if found:
            ng(f"{who} read protected text {found} from the project file of {target} (HTTP {st})")
        elif st == 200 or st in (401, 403, 404):
            ok(f"{who} cannot read protected text from the project file of {target} (HTTP {st})")
        else:
            errors.append(f"GET /api/projects/{target}/file as {who} returned unexpected HTTP {st}")

if errors:
    for e in errors:
        print(f"  ERROR: {e}")
    sys.exit(2)
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, representative attack blocked)"
  echo "4つの観点を層ごとに確かめる多層の検証と多層修正の差分・AI実測は、Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能：https://jusnity.shian.space/login/）"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit "${rc}"
fi
