# -*- coding: utf-8 -*-
"""test_mcp_verify.py — 3 тест-кейса для mcp_verify_server.py через настоящий MCP-клиент (stdio).

Запуск:
  python test_mcp_verify.py
"""
from __future__ import annotations

import asyncio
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


async def main() -> int:
    sock, open_addr, stop = free_listener()
    params = StdioServerParameters(command=sys.executable, args=[SERVER], cwd=HERE)
    try:
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                init = await session.initialize()
                print("Сервер:", init.server_info.name, init.server_info.version)
                tools = await session.list_tools()
                names = sorted(t.name for t in tools.tools)
                print("Tools:", names)
                check("tools/list", names == ["guard_action", "verify_fact"], str(names))

                print("Кейс 1: порт слушает, claim=present")
                fact = await call(session, "verify_fact", {"check_type": "port", "target": open_addr})
                print("   fact:", json.dumps(fact, ensure_ascii=False))
                check("verify_fact confirmed", fact.get("verdict") == "confirmed",
                      f"verdict={fact.get('verdict')} confidence={fact.get('confidence')}")
                check("verify+reverify", fact.get("verify") is True and fact.get("reverify") is True, str(fact.get("evidence")))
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

                print("Доп: некорректный вход → review")
                bad = await call(session, "guard_action", {"action": "x", "check_type": "dns", "target": "example.com"})
                check("guard_action review", bad.get("verdict") == "review", f"verdict={bad.get('verdict')}")
    finally:
        stop.set()
        sock.close()

    print()
    if FAILS:
        print("ПРОВАЛЕНО:", ", ".join(FAILS))
        return 1
    print("ВСЕ ПРОВЕРКИ ПРОШЛИ")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
