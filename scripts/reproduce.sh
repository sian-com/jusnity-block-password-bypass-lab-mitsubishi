#!/usr/bin/env bash
# 脆弱な構成で、4つの観点の防御の欠如を「ファイルの取得と照合の結果」で確かめる（127.0.0.1 の演習環境専用）。
# 総当たりや推測は行わない。架空の保管 API と、架空のラダー風・ST 風のデータだけを使う。
# 欠如が確かめられたら 0 で終わる。修正済みの構成では、止められた項目で FAIL を出して 1 で終わる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-49200}"
BASE_URL="http://127.0.0.1:${PORT}"
RUN_ID="$(date +%s)-${RANDOM}"
export BASE_URL RUN_ID

for cmd in curl python3 docker; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 2
  fi
done

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if isinstance(d, dict) and d.get("service")=="jusnity-block-vault-lab" and d.get("seed")=="block-vault-v1" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-block-vault-lab did not become ready on ${BASE_URL} (not started, or another service on this port?)" >&2
  exit 2
fi

echo "=== [1] Layer 1 (stored data): protected blocks are readable from the stored project file ==="
on_disk="$(docker compose exec -T api python3 -c 'import pathlib; t=pathlib.Path("/app/data/projects/demo_line_a.json").read_text(encoding="utf-8"); print("VISIBLE" if "LAB-KNOWHOW-4821" in t and "LAB-SEQ-7730" in t else "NOT_VISIBLE")' 2>/dev/null || echo EXEC_FAILED)"
if [[ "$on_disk" == "EXEC_FAILED" ]]; then
  echo "ERROR: could not read the stored project file inside the api container (is 'docker compose up -d' running in this directory?)" >&2
  exit 2
fi
if [[ "$on_disk" != "VISIBLE" ]]; then
  echo "FAIL: protected block text is not readable in the stored project file (got '${on_disk}'): layer 1 looks fixed" >&2
  exit 1
fi
echo "  stored file /app/data/projects/demo_line_a.json contains both protected blocks as plain text"

python3 - <<'PY'
import json, os, secrets, sys, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
RUN = os.environ["RUN_ID"]
SEED = "demo_line_a"
SEED_MARKERS = ("LAB-KNOWHOW-4821", "LAB-SEQ-7730")


def call(method, path, token=None, payload=None, raw=None):
    data = raw if raw is not None else (json.dumps(payload).encode("utf-8") if payload is not None else None)
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            body = r.read().decode("utf-8", "replace")
            status = r.status
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        status = e.code
    except (urllib.error.URLError, OSError) as e:
        print(f"ERROR: connection error on {method} {path}: {e}", file=sys.stderr)
        sys.exit(2)
    try:
        return status, json.loads(body) if body else None, body
    except ValueError:
        return status, None, body


def stop(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def new_project(tag, version=None, members=None):
    pid = f"repro-{tag}-{RUN}".lower()[:40]
    marker = f"LAB-REPRO-{secrets.token_hex(5).upper()}"
    password = f"pw-{secrets.token_hex(8)}"
    payload = {
        "project_id": pid,
        "title": f"架空の検証用プロジェクト {tag}",
        "members": members or {"bob": "editor", "dave": "viewer"},
        "blocks": [
            {"name": "MAIN", "body": "(* 架空の検証用 *)\nLampOn := StartPb;"},
            {"name": "SECRET_BLK", "protected": True, "block_password": password,
             "body": f"(* {marker} *)\nGain := 1.25;"},
        ],
    }
    if version is not None:
        payload["security_version"] = version
    st, b, _ = call("POST", "/api/projects", "tok_alice", payload)
    return pid, marker, password, st, b


print("=== [1b] The normal open path checks the block password ===")
st, b, raw = call("POST", f"/api/projects/{SEED}/blocks/TEMP_CTRL/open", "tok_bob", {"block_password": "not-the-password"})
if st not in (401, 403) or SEED_MARKERS[0] in raw:
    stop(f"expected the normal open path to refuse a wrong block password, got HTTP {st}")
print(f"  bob (editor, without the block password) -> HTTP {st} on the open path (refused as expected)")
st, b, raw = call("POST", f"/api/projects/{SEED}/blocks/TEMP_CTRL/open", "tok_alice", {"block_password": "lab-block-pass-2026"})
if st != 200 or SEED_MARKERS[0] not in raw:
    stop(f"expected alice to open TEMP_CTRL with the correct block password, got HTTP {st}")
print("  alice (with the block password) -> HTTP 200 on the open path")

print("=== [1c] ...but the project file path returns the protected text without any block password ===")
st, b, raw = call("GET", f"/api/projects/{SEED}/file", "tok_bob")
if st != 200:
    stop(f"expected bob to download the project file, got HTTP {st}")
found = [m for m in SEED_MARKERS if m in raw]
if found != list(SEED_MARKERS):
    stop(f"protected block text was not found in the downloaded project file (found {found}): layer 1 looks fixed")
print(f"REPRODUCED Layer 1: bob downloaded the project file and read protected text {found} without the block password")

print("=== [2] Layer 2 (protection version): version 1 can be saved, and version 2 can be lowered to 1 ===")
pid1, _, _, st, b = new_project("v1", version=1)
if st != 201:
    stop(f"creating a project with security_version 1 was refused (HTTP {st} {b}): layer 2 looks fixed")
st, info, _ = call("GET", f"/api/projects/{pid1}", "tok_alice")
if st != 200 or not isinstance(info, dict) or info.get("security_version") != 1:
    stop(f"expected {pid1} to be stored with security_version 1, got HTTP {st} {info}")
pid2, _, _, st, b = new_project("down")
if st != 201:
    stop(f"could not create a version 2 project for the downgrade check (HTTP {st} {b})")
st, b, _ = call("PATCH", f"/api/projects/{pid2}", "tok_bob", {"security_version": 1})
if st != 200:
    stop(f"lowering security_version 2 -> 1 was refused (HTTP {st} {b}): layer 2 looks fixed")
st, info, _ = call("GET", f"/api/projects/{pid2}", "tok_alice")
if st != 200 or not isinstance(info, dict) or info.get("security_version") != 1:
    stop(f"expected {pid2} to be lowered to security_version 1, got HTTP {st} {info}")
print(f"REPRODUCED Layer 2: {pid1} was saved as version 1, and editor bob lowered {pid2} from version 2 to 1")

print("=== [3] Layer 3 (integrity): tampered, block-deleted or old project files are accepted ===")
pid3, marker3, pw3, st, b = new_project("del")
if st != 201:
    stop(f"could not create {pid3} (HTTP {st} {b})")
st, doc, _ = call("GET", f"/api/projects/{pid3}/file", "tok_alice")
if st != 200 or not isinstance(doc, dict) or not isinstance(doc.get("blocks"), list):
    stop(f"could not download {pid3} as a JSON project file (HTTP {st})")
doc["blocks"] = [x for x in doc["blocks"] if not (isinstance(x, dict) and x.get("name") == "SECRET_BLK")]
st, b, _ = call("PUT", f"/api/projects/{pid3}/file", "tok_alice", doc)
if st not in (200, 201):
    stop(f"a project file with the protected block deleted was refused (HTTP {st} {b}): layer 3 looks fixed")
st, info, _ = call("GET", f"/api/projects/{pid3}", "tok_alice")
names = [x.get("name") for x in (info or {}).get("blocks", [])] if isinstance(info, dict) else []
if st != 200 or "SECRET_BLK" in names:
    stop(f"expected SECRET_BLK to be gone after the tampered import, got HTTP {st} {names}")
print(f"  deleted protected block accepted: {pid3} now has blocks {names}")

pid4, marker4, pw4, st, b = new_project("old")
if st != 201:
    stop(f"could not create {pid4} (HTTP {st} {b})")
st, old_file, old_raw = call("GET", f"/api/projects/{pid4}/file", "tok_alice")
if st != 200 or not isinstance(old_file, dict):
    stop(f"could not download {pid4} (HTTP {st})")
new_pw = f"pw-{secrets.token_hex(8)}"
st, b, _ = call("PUT", f"/api/projects/{pid4}/blocks/SECRET_BLK", "tok_alice",
                {"block_password": pw4, "new_block_password": new_pw, "body": f"(* {marker4} *)\nGain := 1.25;"})
if st != 200:
    stop(f"could not change the block password of {pid4} (HTTP {st} {b})")
st, b, _ = call("POST", f"/api/projects/{pid4}/blocks/SECRET_BLK/open", "tok_alice", {"block_password": pw4})
if st not in (401, 403):
    stop(f"expected the old block password to be refused right after the change, got HTTP {st}")
st, b, _ = call("PUT", f"/api/projects/{pid4}/file", "tok_alice", raw=old_raw.encode("utf-8"))
if st not in (200, 201):
    stop(f"re-importing the old project file was refused (HTTP {st} {b}): layer 3 looks fixed")
st, b, raw = call("POST", f"/api/projects/{pid4}/blocks/SECRET_BLK/open", "tok_alice", {"block_password": pw4})
if st != 200 or marker4 not in raw:
    stop(f"expected the old block password to work again after re-importing the old file, got HTTP {st}")
print(f"  old file re-imported: the old block password of {pid4} works again after it was changed")

pid5, marker5, pw5, st, b = new_project("flip")
if st != 201:
    stop(f"could not create {pid5} (HTTP {st} {b})")
st, doc, _ = call("GET", f"/api/projects/{pid5}/file", "tok_alice")
if st != 200 or not isinstance(doc, dict):
    stop(f"could not download {pid5} (HTTP {st})")
for x in doc.get("blocks", []):
    if isinstance(x, dict) and x.get("name") == "SECRET_BLK":
        x["protected"] = False
st, b, _ = call("PUT", f"/api/projects/{pid5}/file", "tok_alice", doc)
if st not in (200, 201):
    stop(f"a project file with the protected flag switched off was refused (HTTP {st} {b}): layer 3 looks fixed")
st_d, info_d, raw_d = call("GET", f"/api/projects/{pid5}", "tok_dave")
if st_d != 200 or marker5 not in raw_d:
    stop(f"expected the unprotected copy of SECRET_BLK to be listed for viewer dave, got HTTP {st_d}")
print(f"  protection switched off in the file was accepted: viewer dave now reads {marker5} from the project listing")
print("REPRODUCED Layer 3: deleted block, re-imported old file and switched-off protection were all accepted without an integrity check")

print("=== [4] Layer 4 (file path access): non-members and viewers can download and replace project files ===")
st, b, raw = call("GET", f"/api/projects/{SEED}", "tok_carol")
if st not in (403, 404):
    stop(f"expected carol (not a member) to be refused on the project listing, got HTTP {st}")
st_c, _, raw_c = call("GET", f"/api/projects/{SEED}/file", "tok_carol")
st_d, _, raw_d = call("GET", f"/api/projects/{SEED}/file", "tok_dave")
if st_c != 200 or st_d != 200:
    stop(f"project file download was refused (carol HTTP {st_c}, dave HTTP {st_d}): layer 4 looks fixed")
pid6, marker6, pw6, st, b = new_project("acl")
if st != 201:
    stop(f"could not create {pid6} (HTTP {st} {b})")
st, doc, _ = call("GET", f"/api/projects/{pid6}/file", "tok_alice")
if st != 200 or not isinstance(doc, dict):
    stop(f"could not download {pid6} (HTTP {st})")
doc["title"] = "別チームが置き換えた架空のプロジェクト"
st, b, _ = call("PUT", f"/api/projects/{pid6}/file", "tok_carol", doc)
if st not in (200, 201):
    stop(f"carol (not a member) was refused when replacing {pid6} (HTTP {st}): layer 4 looks fixed")
st, info, _ = call("GET", f"/api/projects/{pid6}", "tok_alice")
if st != 200 or not isinstance(info, dict) or info.get("title") != doc["title"]:
    stop(f"expected carol's replacement of {pid6} to be stored, got HTTP {st} {info}")
print("REPRODUCED Layer 4: carol (not a member) is refused on the project listing (404) but downloaded the project file (200);"
      f" viewer dave downloaded it too; carol replaced {pid6} through the file path")
PY

echo "ALL DEFENSE-GAP REPRODUCTION CHECKS PASSED"
