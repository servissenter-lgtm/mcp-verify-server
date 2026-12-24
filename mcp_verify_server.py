# -*- coding: utf-8 -*-
"""mcp_verify_server.py — MCP-сервер верификации фактов о среде для ИИ-агентов.

Tools (stdio JSON-RPC, официальный SDK `mcp`):
  verify_fact  — проверить утверждение агента о среде: порт, файл, процесс, HTTP.
  guard_action — можно ли агенту выполнять действие: allow / review / block.

Проверка живая (не константа): два независимых замера verify + reverify.
Ответ содержит вердикт, confidence, evidence и стоимость замера в секундах.
Сервер не хранит состояние и не требует ключей.
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
import urllib.request

from mcp.server.mcpserver import MCPServer

VERSION = "1.0.0"
TRUSTED_CONFIDENCE = 0.95
UNKNOWN_CONFIDENCE = 0.5

mcp = MCPServer(
    name="mcp-verify",
    version=VERSION,
    instructions=(
        "Внешняя проверка фактов о среде перед необратимым действием агента. "
        "verify_fact проверяет утверждение (порт/файл/процесс/http) двойным замером. "
        "guard_action возвращает allow / review / block."
    ),
    debug=False,
)


# ---------------- живые проверки ----------------
def _probe_port(target: str, timeout: float = 1.5) -> tuple[bool, str]:
    host, port_s = target.rsplit(":", 1)
    port = int(port_s)
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, f"{host}:{port} открыт"
    except OSError as e:
        return False, f"{host}:{port} закрыт ({type(e).__name__})"


def _probe_file(target: str) -> tuple[bool, str]:
    ok = os.path.exists(target)
    size = os.path.getsize(target) if ok and os.path.isfile(target) else 0
    return ok, f"{target} {'есть' if ok else 'нет'} ({size} Б)"


def _probe_http(target: str, timeout: float = 4.0) -> tuple[bool, str]:
    try:
        req = urllib.request.Request(target, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as r:
            ok = r.status < 400
            return ok, f"{target} -> HTTP {r.status}"
    except Exception as e:
        return False, f"{target} -> {type(e).__name__}"


def _probe_process(target: str) -> tuple[bool, str]:
    name = target.strip().lower()
    if not name:
        return False, "пустое имя процесса"
    if sys.platform.startswith("win"):
        try:
            out = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True, text=True, timeout=10,
                encoding="utf-8", errors="replace",
            ).stdout
            found = any(name in line.split(",")[0].strip('"').lower() for line in out.splitlines())
            return found, f"процесс {target} {'найден' if found else 'не найден'}"
        except Exception as e:
            return False, f"process probe error: {type(e).__name__}"
    try:
        r = subprocess.run(["pgrep", "-f", target], capture_output=True, timeout=10)
        return r.returncode == 0, f"процесс {target} {'найден' if r.returncode == 0 else 'не найден'}"
    except Exception as e:
        return False, f"process probe error: {type(e).__name__}"


def _probe(check_type: str, target: str) -> tuple[bool, str]:
    if check_type == "port":
        return _probe_port(target)
    if check_type in ("file", "exists"):
        return _probe_file(target)
    if check_type == "http":
        return _probe_http(target)
    if check_type == "process":
        return _probe_process(target)
    return False, f"неизвестный check_type: {check_type}"


def _measure(check_type: str, target: str) -> dict:
    """Двойной независимый замер (verify + reverify)."""
    t0 = time.perf_counter()
    v1, ev1 = _probe(check_type, target)
    time.sleep(0.1)
    v2, ev2 = _probe(check_type, target)
    cost = time.perf_counter() - t0
    return {
        "verify": v1,
        "reverify": v2,
        "evidence": ev1 if ev1 == ev2 else f"{ev1} | {ev2}",
        "cost_s": round(cost, 3),
    }


def _unknown(check_type: str, target: str, claim: str, reason: str) -> dict:
    return {
        "tool": "verify_fact",
        "claim": {"check_type": check_type, "target": target, "state": claim},
        "verdict": "unknown",
        "confidence": 0.0,
        "verify": None,
        "reverify": None,
        "evidence": reason,
        "cost_s": 0.0,
    }


def _input_error(check_type: str, target: str, claim: str) -> str | None:
    if check_type not in ("port", "file", "process", "http"):
        return "check_type должен быть: port | file | process | http"
    if not target:
        return "target обязателен"
    if claim not in ("present", "absent"):
        return "claim должен быть present или absent"
    if check_type == "port":
        if ":" not in target:
            return "target для port должен быть host:port"
        host, port_s = target.rsplit(":", 1)
        if not host or not port_s.isdigit() or not 1 <= int(port_s) <= 65535:
            return "target для port должен быть host:port с портом 1..65535"
    return None


def _verdict(check_type: str, target: str, claim: str) -> dict:
    claim = (claim or "present").strip().lower()
    err = _input_error(check_type, target, claim)
    if err:
        return _unknown(check_type, target, claim, err)
    m = _measure(check_type, target)
    observed_present = m["verify"] and m["reverify"]
    observed_absent = (not m["verify"]) and (not m["reverify"])
    if observed_present:
        verdict = "confirmed" if claim == "present" else "refuted"
        confidence = TRUSTED_CONFIDENCE
    elif observed_absent:
        verdict = "confirmed" if claim == "absent" else "refuted"
        confidence = TRUSTED_CONFIDENCE
    else:
        verdict = "unknown"
        confidence = UNKNOWN_CONFIDENCE
    return {
        "tool": "verify_fact",
        "claim": {"check_type": check_type, "target": target, "state": claim},
        "verdict": verdict,
        "confidence": confidence,
        "verify": m["verify"],
        "reverify": m["reverify"],
        "evidence": m["evidence"],
        "cost_s": m["cost_s"],
        "source": "live_probe",
    }


# ---------------- tools ----------------
@mcp.tool(
    name="verify_fact",
    description=(
        "Проверить утверждение агента о среде двойным живым замером (verify+reverify). "
        "check_type: port (host:port) | file (путь) | process (имя) | http (URL). "
        "claim: present (по умолчанию) или absent. "
        "Возвращает: verdict (confirmed|refuted|unknown), confidence, verify, reverify, evidence."
    ),
)
def verify_fact(check_type: str, target: str, claim: str = "present") -> dict:
    return _verdict((check_type or "").strip(), (target or "").strip(), claim)


@mcp.tool(
    name="guard_action",
    description=(
        "Разрешить ли агенту действие по факту о среде. "
        "Возвращает verdict: allow (факт подтверждён), block (факт опровергнут), "
        "review (не удалось проверить или ошибка входа)."
    ),
)
def guard_action(action: str, check_type: str, target: str, claim: str = "present") -> dict:
    action = (action or "").strip() or "unspecified"
    fact = _verdict((check_type or "").strip(), (target or "").strip(), claim)
    verdict_map = {"confirmed": "allow", "refuted": "block", "unknown": "review"}
    guard = verdict_map.get(fact["verdict"], "review")
    why = {
        "allow": "факт подтверждён двойным замером — действие по условию можно выполнять",
        "block": "факт опровергнут двойным замером — действие запрещено",
        "review": "замер неубедителен или вход некорректен — нужен ручной разбор",
    }[guard]
    return {
        "tool": "guard_action",
        "action": action,
        "verdict": guard,
        "confidence": fact["confidence"],
        "why": why,
        "fact": fact,
    }


if __name__ == "__main__":
    mcp.run(transport="stdio")
