# -*- coding: utf-8 -*-
"""test_http_server.py — тест-кейсы HTTP-режима mcp_verify_server.py (streamable HTTP).

Проверяем: /healthz без ключа, /mcp без ключа → 401, initialize/tools/list с ключом,
tools/call списывает пакет вызовов (/v1/me), исчерпание пакета → 402, политика HTTP-режима
(локальные/приватные цели и file/process закрыты по умолчанию), флаги
--allow-private-targets / --allow-local-checks открывают их, --new-key выдаёт ключ.

Запуск:
  python test_http_server.py
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "mcp_verify_server.py")
FAILS: list[str] = []


def check(name: str, cond: bool, detail: str) -> None:
    print(("  OK   " if cond else "  FAIL ") + name + " — " + detail)
    if not cond:
        FAILS.append(name)


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def http(method: str, url: str, payload: dict | None = None, token: str | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    req.add_header("Accept", "application/json, text/event-stream")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8")
        try:
            return e.code, json.loads(body)
        except Exception:
            return e.code, {"raw": body}


def wait_health(port: int, timeout: float = 20.0) -> bool:
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            st, _ = http("GET", f"http://127.0.0.1:{port}/healthz")
            if st == 200:
                return True
        except Exception:
            pass
        time.sleep(0.2)
    return False


def mcp_call(port: int, token: str, name: str, arguments: dict) -> tuple[int, dict]:
    return http("POST", f"http://127.0.0.1:{port}/mcp", {
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }, token)


def tool_payload(res: dict) -> dict:
    result = res.get("result") or {}
    structured = result.get("structuredContent")
    if isinstance(structured, dict) and structured:
        return structured
    for block in result.get("content") or []:
        text = block.get("text")
        if text:
            try:
                return json.loads(text)
            except Exception:
                pass
    return {}


def write_keys(path: str, keys: dict) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"keys": keys}, f)


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="mv_http_")
    keys_file = os.path.join(tmp, "keys.json")
    write_keys(keys_file, {
        "tok_main": {"plan": "compact", "credits": 10, "used": 0},
        "tok_one": {"plan": "trial", "credits": 1, "used": 0},
    })
    env = dict(os.environ)
    env["MCP_VERIFY_KEYS"] = keys_file

    # --- --new-key: выдать ключ CLI ---
    r = subprocess.run([sys.executable, SERVER, "--new-key", "free", "50"], capture_output=True, text=True, env=env)
    out_lines = [ln for ln in r.stdout.strip().splitlines() if ln]
    new_tok = out_lines[-1].strip() if out_lines else ""
    check("cli --new-key rc=0", r.returncode == 0, f"rc={r.returncode} stderr={r.stderr[:120]}")
    check("cli --new-key выдал ключ", new_tok.startswith("mv_"), new_tok[:12] + "...")
    check("cli --new-key записал в keys.json", new_tok in json.load(open(keys_file, encoding="utf-8"))["keys"], "ok")

    # --- сервер по умолчанию (без флагов) ---
    port = free_port()
    srv = subprocess.Popen([sys.executable, SERVER, "--http", "--port", str(port), "--log-level", "warning"],
                           cwd=HERE, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        up = wait_health(port)
        check("/healthz отвечает без ключа", up, f"port={port}")
        if not up:
            print(srv.stdout.read().decode("utf-8", "replace")[:800] if srv.stdout else "")
            return 1
        st, body = http("GET", f"http://127.0.0.1:{port}/healthz")
        check("healthz: status=ok, version", st == 200 and body.get("status") == "ok" and body.get("version") == "1.7.0", str(body))

        st, body = http("POST", f"http://127.0.0.1:{port}/mcp", {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
        })
        check("POST /mcp без ключа → 401", st == 401, f"status={st} body={str(body)[:100]}")

        st, body = http("GET", f"http://127.0.0.1:{port}/v1/me", token="bad_token")
        check("/v1/me с чужим ключом → 401", st == 401, f"status={st}")

        st, body = http("POST", f"http://127.0.0.1:{port}/mcp", {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
        }, token="tok_main")
        info = (body.get("result") or {}).get("serverInfo") or {}
        check("initialize с ключом → mcp-verify 1.7.0", st == 200 and info.get("name") == "mcp-verify" and info.get("version") == "1.7.0",
              f"status={st} serverInfo={info}")

        st, body = http("POST", f"http://127.0.0.1:{port}/mcp", {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, token="tok_main")
        names = sorted(t.get("name") for t in ((body.get("result") or {}).get("tools") or []))
        check("tools/list: 4 инструмента", st == 200 and names == ["guard_action", "verify_fact", "verify_many", "verify_receipt"], str(names))

        st, body = http("GET", f"http://127.0.0.1:{port}/v1/me", token="tok_main")
        check("/v1/me до вызовов: credits_left=10, used=0", st == 200 and body.get("credits_left") == 10 and body.get("used") == 0, str(body))

        # политика: приватный адрес запрещён
        st, body = mcp_call(port, "tok_main", "verify_fact", {"check_type": "port", "target": "127.0.0.1:9"})
        fact = tool_payload(body)
        check("HTTP-режим: приватный адрес → unknown (политика)", st == 200 and fact.get("verdict") == "unknown" and "запрещено" in (fact.get("evidence") or ""),
              f"verdict={fact.get('verdict')} evidence={fact.get('evidence')}")

        # политика: file недоступен
        st, body = mcp_call(port, "tok_main", "verify_fact", {"check_type": "file", "target": SERVER})
        fact = tool_payload(body)
        check("HTTP-режим: file → unknown (недоступен)", st == 200 and fact.get("verdict") == "unknown" and "недоступен" in (fact.get("evidence") or ""),
              f"verdict={fact.get('verdict')} evidence={fact.get('evidence')}")

        # батч считается одним вызовом
        st, body = mcp_call(port, "tok_main", "verify_many", {"checks": [{"check_type": "dns", "target": "example.com"}]})
        check("verify_many через HTTP отвечает", st == 200 and (tool_payload(body).get("total") == 1), str(tool_payload(body).get("total")))

        st, body = http("GET", f"http://127.0.0.1:{port}/v1/me", token="tok_main")
        check("после 3 tools/call: credits_left=7, used=3", st == 200 and body.get("credits_left") == 7 and body.get("used") == 3, str(body))

        # исчерпание пакета: у tok_one 1 вызов
        st, body = mcp_call(port, "tok_one", "verify_fact", {"check_type": "dns", "target": "example.com"})
        check("tok_one: первый вызов 200", st == 200, f"status={st}")
        st, body = mcp_call(port, "tok_one", "verify_fact", {"check_type": "dns", "target": "example.com"})
        check("tok_one: второй вызов → 402 payment_required", st == 402 and body.get("error") == "payment_required", f"status={st} body={str(body)[:120]}")
        st, body = http("GET", f"http://127.0.0.1:{port}/v1/me", token="tok_one")
        check("tok_one: credits_left=0, used=1", st == 200 and body.get("credits_left") == 0 and body.get("used") == 1, str(body))

        # tools/list не тратит пакет
        http("POST", f"http://127.0.0.1:{port}/mcp", {"jsonrpc": "2.0", "id": 3, "method": "tools/list"}, token="tok_one")
        st, body = http("GET", f"http://127.0.0.1:{port}/v1/me", token="tok_one")
        check("tools/list пакет не тратит", body.get("used") == 1, str(body))
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=5)
        except Exception:
            srv.kill()

    # --- сервер с флагами (свой контур): приватные цели и локальные проверки открыты ---
    port2 = free_port()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(8)
    open_addr = "127.0.0.1:%d" % sock.getsockname()[1]
    srv2 = subprocess.Popen([sys.executable, SERVER, "--http", "--port", str(port2), "--log-level", "warning",
                             "--allow-private-targets", "--allow-local-checks"],
                            cwd=HERE, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        up = wait_health(port2)
        check("сервер с флагами поднялся", up, f"port={port2}")
        if up:
            st, body = mcp_call(port2, "tok_main", "verify_fact", {"check_type": "port", "target": open_addr})
            fact = tool_payload(body)
            check("--allow-private-targets: порт подтверждён", st == 200 and fact.get("verdict") == "confirmed",
                  f"verdict={fact.get('verdict')} evidence={fact.get('evidence')}")
            st, body = mcp_call(port2, "tok_main", "verify_fact", {"check_type": "file", "target": SERVER})
            fact = tool_payload(body)
            check("--allow-local-checks: файл подтверждён", st == 200 and fact.get("verdict") == "confirmed",
                  f"verdict={fact.get('verdict')} evidence={fact.get('evidence')}")
    finally:
        sock.close()
        srv2.terminate()
        try:
            srv2.wait(timeout=5)
        except Exception:
            srv2.kill()

    print()
    if FAILS:
        print("FAILED: " + ", ".join(FAILS))
        return 1
    print("HTTP TESTS OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
