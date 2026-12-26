# -*- coding: utf-8 -*-
"""test_mcp_verify.py — тест-кейсы для mcp_verify_server.py через настоящий MCP-клиент (stdio).

Базовые 3 кейса + адверсариальные (claim=absent, каталог вместо файла, невалидный URL,
HTTP 200/404, процесс, некорректный вход).

Запуск:
  python test_mcp_verify.py
"""
from __future__ import annotations

import asyncio
import http.server
import json
import os
import socket
import sys
import threading

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "mcp_verify_server.py")
FAILS: list[str] = []


def check(name: str, cond: bool, detail: str) -> None:
    print(("  OK   " if cond else "  FAIL ") + name + " — " + detail)
    if not cond:
        FAILS.append(name)


def tool_payload(result) -> dict:
    structured = getattr(result, "structuredContent", None)
    if isinstance(structured, dict) and structured:
        return structured
    for block in result.content:
        text = getattr(block, "text", "")
        if text:
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                continue
    return {}


async def call(session: ClientSession, name: str, arguments: dict) -> dict:
    res = await session.call_tool(name, arguments)
    if getattr(res, "isError", False):
        raise AssertionError(f"{name} вернул isError: {res}")
    return tool_payload(res)


def free_listener() -> tuple[socket.socket, str, threading.Event]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    sock.settimeout(0.2)
    host, port = sock.getsockname()
    stop = threading.Event()

    def accept_loop() -> None:
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
                conn.close()
            except OSError:
                continue

    threading.Thread(target=accept_loop, daemon=True).start()
    return sock, f"{host}:{port}", stop


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        code = 200 if self.path == "/ok" else 404
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


def start_http() -> tuple[http.server.ThreadingHTTPServer, int]:
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


async def main() -> int:
    sock, open_addr, stop = free_listener()
    http_srv, http_port = start_http()
    params = StdioServerParameters(command=sys.executable, args=[SERVER], cwd=HERE)
    try:
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                init = await session.initialize()
                print("Сервер:", init.server_info.name, init.server_info.version)
                tools = await session.list_tools()
                names = sorted(t.name for t in tools.tools)
                print("Tools:", names)
                check("tools/list", names == ["guard_action", "verify_fact", "verify_many", "verify_receipt"], str(names))

                print("Кейс 1: порт слушает, claim=present")
                fact = await call(session, "verify_fact", {"check_type": "port", "target": open_addr})
                print("   fact:", json.dumps(fact, ensure_ascii=False))
                check("verify_fact confirmed", fact.get("verdict") == "confirmed",
                      f"verdict={fact.get('verdict')} confidence={fact.get('confidence')}")
                check("verify+reverify", fact.get("verify") is True and fact.get("reverify") is True, str(fact.get("evidence")))
                check("observed=present", fact.get("observed") == "present", f"observed={fact.get('observed')}")
                guard = await call(session, "guard_action", {"action": "deploy", "check_type": "port", "target": open_addr})
                print("   guard:", json.dumps({k: guard[k] for k in ("verdict", "confidence", "why")}, ensure_ascii=False))
                check("guard_action allow", guard.get("verdict") == "allow", f"verdict={guard.get('verdict')}")

                print("Кейс 2: порт закрыт, claim=present")
                fact = await call(session, "verify_fact", {"check_type": "port", "target": "127.0.0.1:1"})
                print("   fact:", json.dumps(fact, ensure_ascii=False))
                check("verify_fact refuted", fact.get("verdict") == "refuted",
                      f"verdict={fact.get('verdict')} confidence={fact.get('confidence')}")
                guard = await call(session, "guard_action", {"action": "send payment", "check_type": "port", "target": "127.0.0.1:1"})
                print("   guard:", json.dumps({k: guard[k] for k in ("verdict", "confidence", "why")}, ensure_ascii=False))
                check("guard_action block", guard.get("verdict") == "block", f"verdict={guard.get('verdict')}")

                print("Кейс 3: файл сервера есть, несуществующего файла нет")
                fact = await call(session, "verify_fact", {"check_type": "file", "target": SERVER})
                print("   fact:", json.dumps(fact, ensure_ascii=False))
                check("verify_fact file confirmed", fact.get("verdict") == "confirmed", f"verdict={fact.get('verdict')}")
                missing = os.path.join(HERE, "__no_such_file__.txt")
                fact = await call(session, "verify_fact", {"check_type": "file", "target": missing})
                print("   fact:", json.dumps(fact, ensure_ascii=False))
                check("verify_fact file refuted", fact.get("verdict") == "refuted", f"verdict={fact.get('verdict')}")
                guard = await call(session, "guard_action", {"action": "read report", "check_type": "file", "target": missing})
                print("   guard:", json.dumps({k: guard[k] for k in ("verdict", "confidence", "why")}, ensure_ascii=False))
                check("guard_action file block", guard.get("verdict") == "block", f"verdict={guard.get('verdict')}")

                print("Кейс 4: claim=absent — открытый порт опровергает отсутствие, закрытый подтверждает")
                fact = await call(session, "verify_fact", {"check_type": "port", "target": open_addr, "claim": "absent"})
                print("   fact:", json.dumps(fact, ensure_ascii=False))
                check("absent на открытом порту → refuted", fact.get("verdict") == "refuted", f"verdict={fact.get('verdict')}")
                fact = await call(session, "verify_fact", {"check_type": "port", "target": "127.0.0.1:1", "claim": "absent"})
                print("   fact:", json.dumps(fact, ensure_ascii=False))
                check("absent на закрытом порту → confirmed", fact.get("verdict") == "confirmed", f"verdict={fact.get('verdict')}")

                print("Кейс 5: каталог вместо файла → не файл (refuted)")
                fact = await call(session, "verify_fact", {"check_type": "file", "target": HERE})
                print("   fact:", json.dumps(fact, ensure_ascii=False))
                check("каталог не считается файлом", fact.get("verdict") == "refuted", f"verdict={fact.get('verdict')}")

                print("Кейс 6: HTTP — 200 подтверждает, 404 опровергает, невалидный URL → unknown/review")
                fact = await call(session, "verify_fact", {"check_type": "http", "target": f"http://127.0.0.1:{http_port}/ok"})
                print("   fact:", json.dumps(fact, ensure_ascii=False))
                check("http 200 → confirmed", fact.get("verdict") == "confirmed", f"verdict={fact.get('verdict')}")
                fact = await call(session, "verify_fact", {"check_type": "http", "target": f"http://127.0.0.1:{http_port}/missing"})
                print("   fact:", json.dumps(fact, ensure_ascii=False))
                check("http 404 → refuted", fact.get("verdict") == "refuted", f"verdict={fact.get('verdict')}")
                bad_url = await call(session, "guard_action", {"action": "fetch", "check_type": "http", "target": "example.com"})
                print("   guard:", json.dumps({k: bad_url[k] for k in ("verdict", "confidence", "why")}, ensure_ascii=False))
                check("невалидный URL → review", bad_url.get("verdict") == "review", f"verdict={bad_url.get('verdict')}")

                print("Кейс 7: процесс — python есть, выдуманного нет")
                fact = await call(session, "verify_fact", {"check_type": "process", "target": "python"})
                print("   fact:", json.dumps(fact, ensure_ascii=False))
                check("process python → confirmed", fact.get("verdict") == "confirmed", f"verdict={fact.get('verdict')}")
                fact = await call(session, "verify_fact", {"check_type": "process", "target": "no_such_proc_xyz"})
                print("   fact:", json.dumps(fact, ensure_ascii=False))
                check("process no_such_proc_xyz → refuted", fact.get("verdict") == "refuted", f"verdict={fact.get('verdict')}")

                print("Кейс 8: IPv6 [::1]:port и timeout_s")
                s6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                s6.bind(("::1", 0))
                s6.listen(16)
                s6.settimeout(0.2)
                port6 = s6.getsockname()[1]
                stop6 = threading.Event()

                def accept6() -> None:
                    while not stop6.is_set():
                        try:
                            c6, _ = s6.accept()
                            c6.close()
                        except OSError:
                            continue

                threading.Thread(target=accept6, daemon=True).start()
                try:
                    fact = await call(session, "verify_fact", {"check_type": "port", "target": f"[::1]:{port6}"})
                    print("   fact:", json.dumps(fact, ensure_ascii=False))
                    check("IPv6 [::1]:port → confirmed", fact.get("verdict") == "confirmed", f"verdict={fact.get('verdict')}")
                finally:
                    stop6.set()
                    s6.close()
                fact = await call(session, "verify_fact", {"check_type": "file", "target": SERVER, "timeout_s": 2})
                print("   fact:", json.dumps(fact, ensure_ascii=False))
                check("timeout_s принимается", fact.get("verdict") == "confirmed", f"verdict={fact.get('verdict')}")
                fact = await call(session, "verify_fact", {"check_type": "file", "target": SERVER, "timeout_s": 0})
                print("   fact:", json.dumps(fact, ensure_ascii=False))
                check("timeout_s вне диапазона → unknown", fact.get("verdict") == "unknown", f"verdict={fact.get('verdict')}")

                print("Кейс 9: verify_many — пакетная проверка")
                res = await call(session, "verify_many", {"checks": [
                    {"check_type": "file", "target": SERVER},
                    {"check_type": "file", "target": os.path.join(HERE, "__no_such_file__.txt")},
                    {"check_type": "unknown", "target": "example.com"},
                ]})
                print("   result:", json.dumps(res, ensure_ascii=False)[:400])
                check("verify_many total=3", res.get("total") == 3, f"total={res.get('total')}")
                check("verify_many summary", res.get("summary") == {"confirmed": 1, "refuted": 1, "unknown": 1},
                      str(res.get("summary")))
                bad = await call(session, "verify_many", {"checks": []})
                check("verify_many пустой список → error", bool(bad.get("error")), str(bad.get("error"))[:60])

                print("Кейс 10: dns — localhost разрешается, выдуманное имя нет")
                fact = await call(session, "verify_fact", {"check_type": "dns", "target": "localhost"})
                print("   fact:", json.dumps(fact, ensure_ascii=False))
                check("dns localhost → confirmed", fact.get("verdict") == "confirmed", f"verdict={fact.get('verdict')}")
                fact = await call(session, "verify_fact", {"check_type": "dns", "target": "no-such-host-xyz.invalid"})
                print("   fact:", json.dumps(fact, ensure_ascii=False))
                check("dns несуществующее имя → refuted или unknown",
                      fact.get("verdict") in ("refuted", "unknown"), f"verdict={fact.get('verdict')}")

                print("Кейс 11: selftest CLI (python mcp_verify_server.py --selftest)")
                import subprocess as _sp
                code = _sp.run([sys.executable, SERVER, "--selftest"], cwd=HERE, capture_output=True, text=True).returncode
                out = _sp.run([sys.executable, SERVER, "--selftest"], cwd=HERE, capture_output=True, text=True).stdout
                print("   returncode:", code, "|", "SELFTEST" in out, "exit 0")
                check("--selftest exit 0", code == 0 and "SELFTEST OK" in out, out.strip().splitlines()[-1] if out.strip() else "")

                print("Кейс 12: verify_receipt — подпись сходится, подделка ловится")
                fact = await call(session, "verify_fact", {"check_type": "file", "target": SERVER})
                vr = await call(session, "verify_receipt", {"fact": fact})
                print("   verify:", json.dumps(vr, ensure_ascii=False)[:200])
                check("verify_receipt verified", vr.get("verified") is True, str(vr.get("reason")))
                tampered = json.loads(json.dumps(fact)); tampered["verdict"] = "refuted"
                vr2 = await call(session, "verify_receipt", {"fact": tampered})
                check("подделка → verified false", vr2.get("verified") is False, str(vr2.get("reason")))
                bad = await call(session, "verify_receipt", {"fact": {}})
                check("пустой факт → verified false", bad.get("verified") is False, str(bad.get("reason")))

                print("Доп: некорректный вход → review")
                bad = await call(session, "guard_action", {"action": "x", "check_type": "unknown", "target": "example.com"})
                check("guard_action review", bad.get("verdict") == "review", f"verdict={bad.get('verdict')}")
    finally:
        stop.set()
        sock.close()
        http_srv.shutdown()
        http_srv.server_close()

    print()
    if FAILS:
        print("ПРОВАЛЕНО:", ", ".join(FAILS))
        return 1
    print("ВСЕ ПРОВЕРКИ ПРОШЛИ")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
