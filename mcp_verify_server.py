# -*- coding: utf-8 -*-
"""mcp_verify_server.py — MCP-сервер верификации фактов о среде для ИИ-агентов.

Tools (JSON-RPC, официальный SDK `mcp`):
  verify_fact  — проверить утверждение агента о среде: порт, файл, процесс, HTTP.
  guard_action — можно ли агенту выполнять действие: allow / review / block.

Транспорт:
  stdio (по умолчанию) — локально, без оплаты;
  streamable HTTP (--http) — ключ Bearer, тарифные пакеты вызовов (/mcp, /healthz, /v1/me).

Проверка живая (не константа): два независимых замера verify + reverify.
Каждый замер даёт три состояния: подтверждено / опровергнуто / неопределимо.
Неопределимый результат (таймаут, DNS, TLS, каталог вместо файла, расхождение
замеров) — это `unknown` → `review`, а не «опровергнуто».
"""
from __future__ import annotations

import base64
import datetime
import ipaddress
import json
import os
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

from mcp.server.mcpserver import MCPServer

VERSION = "1.7.0"
TRUSTED_CONFIDENCE = 0.95
UNKNOWN_CONFIDENCE = 0.5
PORT_TIMEOUT = 4.0
HTTP_TIMEOUT = 5.0

mcp = MCPServer(
    name="mcp-verify",
    version=VERSION,
    instructions=(
        "Внешняя проверка фактов о среде перед необратимым действием агента. "
        "verify_fact проверяет утверждение (порт/файл/процесс/http) двойным замером: "
        "confirmed / refuted / unknown. Неопределимый результат — это unknown (review). "
        "guard_action возвращает allow / review / block."
    ),
    debug=False,
)


# ---------------- режим работы и политика HTTP-режима ----------------
MODE = {"http": False, "allow_private": True, "allow_local_checks": True}

CONFIG_DIR = os.path.join(os.path.expanduser("~"), ".config", "mcp-verify-server")
KEYS_ENV = "MCP_VERIFY_KEYS"
DEFAULT_KEYS_FILE = os.path.join(CONFIG_DIR, "keys.json")


def _keys_path() -> str:
    return os.environ.get(KEYS_ENV) or DEFAULT_KEYS_FILE


def _load_keys(path: str | None = None) -> dict:
    p = path or _keys_path()
    try:
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("keys"), dict):
            return data
    except FileNotFoundError:
        pass
    except Exception:
        pass
    return {"keys": {}}


def _save_keys(data: dict, path: str | None = None) -> None:
    p = path or _keys_path()
    os.makedirs(os.path.dirname(p), exist_ok=True)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, p)


def _new_key(plan: str, credits: int, path: str | None = None) -> str:
    """Выдать новый ключ клиента (тариф plan, пакет credits вызовов)."""
    data = _load_keys(path)
    token = "mv_" + secrets.token_urlsafe(24)
    data["keys"][token] = {
        "plan": plan,
        "credits": int(credits),
        "used": 0,
        "created": datetime.datetime.now().astimezone().isoformat(),
    }
    _save_keys(data, path)
    return token


def _spend_key(token: str, n: int = 1) -> dict | None:
    """Списать n вызовов с пакета ключа; вернуть запись ключа или None."""
    p = _keys_path()
    data = _load_keys(p)
    rec = data["keys"].get(token)
    if rec is None:
        return None
    rec["credits"] = int(rec.get("credits", 0)) - n
    rec["used"] = int(rec.get("used", 0)) + n
    try:
        _save_keys(data, p)
    except Exception:
        pass
    return rec


def _forbidden_host(host: str) -> bool:
    """True — адрес локальный/приватный/служебный (нельзя в публичном HTTP-режиме)."""
    h = (host or "").strip().strip("[]").lower().rstrip(".")
    if not h:
        return True
    if h == "localhost" or h.endswith(".localhost") or h.endswith(".local") or h.endswith(".internal"):
        return True
    try:
        infos = socket.getaddrinfo(h, None)
    except OSError:
        return False  # не разрешается — пусть проба сама вернёт unknown
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0].split("%")[0])
        except ValueError:
            return True
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            return True
    return False


def _policy_error(check_type: str, target: str) -> str | None:
    """Ограничения HTTP-режима (в stdio всё разрешено)."""
    if check_type in ("file", "process") and not MODE["allow_local_checks"]:
        return f"check_type={check_type} недоступен в HTTP-режиме (это проверка локального хоста сервера)"
    if check_type in ("port", "http", "dns") and not MODE["allow_private"]:
        host = ""
        try:
            if check_type == "port":
                host, _ = _parse_host_port(target)
            elif check_type == "http":
                host = urlparse(target).hostname or ""
            elif check_type == "dns":
                host = target.strip()
        except ValueError:
            return None
        if host and _forbidden_host(host):
            return "target указывает на локальный или приватный адрес — запрещено в HTTP-режиме"
    return None


# ---------------- разбор адреса ----------------
def _parse_host_port(target: str) -> tuple[str, int]:
    """host:port или [IPv6]:port -> (host, port)."""
    if target.startswith("["):
        end = target.find("]")
        if end == -1 or end + 1 >= len(target) or target[end + 1] != ":":
            raise ValueError("ожидается [IPv6]:port")
        host = target[1:end]
        port_s = target[end + 2:]
    else:
        host, port_s = target.rsplit(":", 1)
    return host, int(port_s)


# ---------------- квитанция (Ed25519, свой ключ на диске, только при установленном cryptography) ----------------
RECEIPT_DIR = os.path.join(os.path.expanduser("~"), ".config", "mcp-verify-server")
RECEIPT_KEY = os.path.join(RECEIPT_DIR, "receipt-key")
_KEY_STATE = None  # (priv, ed25519) | None


def _canon(fact: dict) -> bytes:
    claim = fact.get("claim") or {}
    tool = fact.get("tool", "verify_fact")
    parts = [
        "mcp-verify-receipt-v1", tool,
        claim.get("check_type", "") or fact.get("action", ""),
        claim.get("target", ""),
        claim.get("state", ""),
        fact.get("verdict", ""),
        f"{float(fact.get('confidence', 0)):.2f}",
        fact.get("observed", "unknown"),
    ]
    return "\0".join(parts).encode("utf-8")


def _make_receipt(fact: dict) -> dict | None:
    """Подпись Ed25519 канона факта; None — cryptography недоступен."""
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: F811
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    except Exception:
        return None
    global _KEY_STATE
    if _KEY_STATE is None:
        try:
            os.makedirs(RECEIPT_DIR, exist_ok=True)
            if os.path.exists(RECEIPT_KEY):
                raw = base64.b64decode(open(RECEIPT_KEY).read().strip())
            else:
                raw = os.urandom(32)
                open(RECEIPT_KEY, "w").write(base64.b64encode(raw).decode())
            priv = ed25519.Ed25519PrivateKey.from_private_bytes(raw[:32])
            _KEY_STATE = (priv, ed25519, Encoding, PublicFormat)
        except Exception:
            _KEY_STATE = False
    if not _KEY_STATE:
        return None
    priv, ed25519, Encoding, PublicFormat = _KEY_STATE
    claim = fact.get("claim") or {}
    tool = fact.get("tool", "verify_fact")
    canon = _canon(fact)
    try:
        pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        sig = priv.sign(canon)
    except Exception:
        return None
    now = datetime.datetime.now().astimezone().isoformat()
    return {
        "alg": "ed25519",
        "v": 1,
        "file": RECEIPT_KEY,
        "pub": base64.b64encode(pub).decode(),
        "sig": base64.b64encode(sig).decode(),
        "ts": now,
    }


# ---------------- живые проверки: (состояние, evidence) ----------------
# состояние: True — наблюдаемо, False — опровергнуто, None — неопределимо
def _probe_port(target: str, timeout: float = PORT_TIMEOUT) -> tuple[bool | None, str]:
    host, port = _parse_host_port(target)
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, f"{host}:{port} открыт"
    except ConnectionRefusedError:
        return False, f"{host}:{port} отказ в соединении"
    except (TimeoutError, socket.timeout):
        return None, f"{host}:{port} нет ответа за {timeout} с (таймаут — фильтр/порт не подтверждён)"
    except socket.gaierror as e:
        return None, f"{host}:{port} DNS не разрешён ({type(e).__name__})"
    except OSError as e:
        return None, f"{host}:{port} ошибка {type(e).__name__}"


def _probe_file(target: str) -> tuple[bool | None, str]:
    if os.path.isdir(target):
        return False, f"{target} — каталог, не файл"
    try:
        ok = os.path.isfile(target)
        size = os.path.getsize(target) if ok else 0
        return ok, f"{target} {'есть' if ok else 'нет'} ({size} Б)"
    except OSError as e:
        return None, f"{target} ошибка доступа: {type(e).__name__}"


def _probe_http(target: str, timeout: float = HTTP_TIMEOUT) -> tuple[bool | None, str]:
    try:
        req = urllib.request.Request(
            target, method="GET", headers={"User-Agent": f"mcp-verify-server/{VERSION}"}
        )
        with urllib.request.urlopen(req, timeout=timeout) as r:
            ok = r.status < 400
            return ok, f"{target} -> HTTP {r.status}"
    except urllib.error.HTTPError as e:
        return False, f"{target} -> HTTP {e.code}"
    except urllib.error.URLError as e:
        reason = e.reason
        if isinstance(reason, ConnectionRefusedError):
            return False, f"{target} -> отказ в соединении"
        if isinstance(reason, (TimeoutError, socket.timeout)):
            return None, f"{target} -> таймаут {timeout} с"
        if isinstance(reason, socket.gaierror):
            return None, f"{target} -> DNS не разрешён ({type(reason).__name__})"
        if isinstance(reason, ssl.SSLError):
            return None, f"{target} -> SSL ошибка ({type(reason).__name__})"
        return None, f"{target} -> ошибка соединения ({type(reason).__name__})"
    except ValueError:
        return None, f"{target} -> невалидный URL"
    except Exception as e:
        return None, f"{target} -> ошибка {type(e).__name__}"


def _probe_dns(target: str) -> tuple[bool | None, str]:
    host = target.strip()
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as e:
        code = getattr(e, "errno", None)
        if code is not None and code == getattr(socket, "EAI_NONAME", code):
            return False, f"{host}: имя не разрешается (DNS)"
        return None, f"{host}: ошибка DNS ({type(e).__name__} {code})"
    except OSError as e:
        return None, f"{host}: ошибка DNS ({type(e).__name__})"
    addrs = sorted({ai[4][0] for ai in infos})
    return True, f"{host} -> {', '.join(addrs[:4])}"


def _probe_process(target: str) -> tuple[bool | None, str]:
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
        except Exception as e:
            return None, f"process probe error: {type(e).__name__}"
        found = any(name in line.split(",")[0].strip('"').lower() for line in out.splitlines())
        return found, f"процесс {target} {'найден' if found else 'не найден'}"
    try:
        r = subprocess.run(["pgrep", "-f", target], capture_output=True, timeout=10)
    except FileNotFoundError:
        return None, "process probe error: pgrep не найден"
    except Exception as e:
        return None, f"process probe error: {type(e).__name__}"
    if r.returncode == 0:
        return True, f"процесс {target} найден"
    if r.returncode == 1:
        return False, f"процесс {target} не найден"
    return None, f"process probe error: pgrep код {r.returncode}"


def _probe(check_type: str, target: str, timeout: float | None = None) -> tuple[bool | None, str]:
    if check_type == "port":
        return _probe_port(target, timeout if timeout else PORT_TIMEOUT)
    if check_type in ("file", "exists"):
        return _probe_file(target)
    if check_type == "http":
        return _probe_http(target, timeout if timeout else HTTP_TIMEOUT)
    if check_type == "process":
        return _probe_process(target)
    if check_type == "dns":
        return _probe_dns(target)
    return None, f"неизвестный check_type: {check_type}"


def _measure(check_type: str, target: str, timeout: float | None = None) -> dict:
    """Двойной независимый замер (verify + reverify)."""
    t0 = time.perf_counter()
    v1, ev1 = _probe(check_type, target, timeout)
    time.sleep(0.1)
    v2, ev2 = _probe(check_type, target, timeout)
    cost = time.perf_counter() - t0
    if v1 is True and v2 is True:
        observed = "present"
    elif v1 is False and v2 is False:
        observed = "absent"
    else:
        observed = "unknown"
    return {
        "verify": v1,
        "reverify": v2,
        "observed": observed,
        "evidence": ev1 if ev1 == ev2 else f"{ev1} | {ev2}",
        "cost_s": round(cost, 3),
    }


def _unknown(check_type: str, target: str, claim: str, reason: str) -> dict:
    f = {
        "tool": "verify_fact",
        "claim": {"check_type": check_type, "target": target, "state": claim},
        "verdict": "unknown",
        "observed": "unknown",
        "confidence": 0.0,
        "verify": None,
        "reverify": None,
        "evidence": reason,
        "cost_s": 0.0,
    }
    r = _make_receipt(f)
    f["receipt"] = r if r else {"alg": "none"}
    return f


def _input_error(check_type: str, target: str, claim: str) -> str | None:
    if check_type not in ("port", "file", "process", "http", "dns"):
        return "check_type должен быть: port | file | process | http | dns"
    if not target:
        return "target обязателен"
    if claim not in ("present", "absent"):
        return "claim должен быть present или absent"
    if check_type == "port":
        if ":" not in target:
            return "target для port должен быть host:port (IPv6: [адрес]:порт)"
        try:
            host, port = _parse_host_port(target)
        except ValueError:
            return "target для port должен быть host:port с портом 1..65535"
        if not host or not 1 <= port <= 65535:
            return "target для port должен быть host:port с портом 1..65535"
    if check_type == "http":
        u = urlparse(target)
        if u.scheme not in ("http", "https") or not u.netloc:
            return "target для http должен быть URL http://... или https://..."
    return None


def _verdict(check_type: str, target: str, claim: str, timeout_s: float | None = None) -> dict:
    claim = (claim or "present").strip().lower()
    err = _input_error(check_type, target, claim)
    if err:
        return _unknown(check_type, target, claim, err)
    perr = _policy_error(check_type, target)
    if perr:
        return _unknown(check_type, target, claim, perr)
    tmo = None
    if timeout_s is not None:
        try:
            tmo = float(timeout_s)
        except (TypeError, ValueError):
            return _unknown(check_type, target, claim, "timeout_s должен быть числом в диапазоне 0.2..30 с")
        if not 0.2 <= tmo <= 30:
            return _unknown(check_type, target, claim, "timeout_s должен быть в диапазоне 0.2..30 с")
    m = _measure(check_type, target, tmo)
    observed = m["observed"]
    if observed == "present":
        verdict = "confirmed" if claim == "present" else "refuted"
        confidence = TRUSTED_CONFIDENCE
    elif observed == "absent":
        verdict = "confirmed" if claim == "absent" else "refuted"
        confidence = TRUSTED_CONFIDENCE
    else:
        verdict = "unknown"
        confidence = UNKNOWN_CONFIDENCE
    fact = {
        "tool": "verify_fact",
        "claim": {"check_type": check_type, "target": target, "state": claim},
        "verdict": verdict,
        "observed": observed,
        "confidence": confidence,
        "verify": m["verify"],
        "reverify": m["reverify"],
        "evidence": m["evidence"],
        "cost_s": m["cost_s"],
        "source": "live_probe",
    }
    rr = _make_receipt(fact)
    fact["receipt"] = rr if rr else {"alg": "none"}
    return fact


# ---------------- tools ----------------
@mcp.tool(
    name="verify_fact",
    description=(
        "Проверить утверждение агента о среде двойным живым замером (verify+reverify). "
        "check_type: port (host:port или [IPv6]:port) | file (путь к файлу) | process (имя) | "
        "http (URL http:// или https://) | dns (имя хоста). claim: present (по умолчанию) или absent. "
        "timeout_s — опционально 0.2..30 с на один замер. "
        "Таймаут/DNS/TLS/расхождение замеров → unknown (это не опровержение, а неопределимость). "
        "Возвращает: verdict (confirmed|refuted|unknown), observed (present|absent|unknown), "
        "confidence, verify, reverify, evidence, cost_s."
    ),
)
def verify_fact(
    check_type: str,
    target: str,
    claim: str = "present",
    timeout_s: float | None = None,
) -> dict:
    return _verdict((check_type or "").strip(), (target or "").strip(), claim, timeout_s)


@mcp.tool(
    name="guard_action",
    description=(
        "Разрешить ли агенту действие по факту о среде. "
        "timeout_s — опционально 0.2..30 с. "
        "Возвращает verdict: allow (факт подтверждён), block (факт опровергнут), "
        "review (не удалось проверить или ошибка входа)."
    ),
)
def guard_action(
    action: str,
    check_type: str,
    target: str,
    claim: str = "present",
    timeout_s: float | None = None,
) -> dict:
    action = (action or "").strip() or "unspecified"
    fact = _verdict((check_type or "").strip(), (target or "").strip(), claim, timeout_s)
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


MAX_BATCH = 20


@mcp.tool(
    name="verify_many",
    description=(
        "Пакетная проверка до 20 утверждений о среде за один вызов. "
        "checks: список объектов {check_type, target, claim?, timeout_s?}. "
        "Возвращает results (по каждому: verdict confirmed|refuted|unknown, observed, "
        "confidence, evidence, cost_s) и summary (confirmed/refuted/unknown)."
    ),
)
def verify_many(checks: list[dict]) -> dict:
    if not isinstance(checks, list) or not checks:
        return {
            "tool": "verify_many",
            "error": "checks должен быть непустым списком до 20 элементов",
            "total": 0, "results": [],
            "summary": {"confirmed": 0, "refuted": 0, "unknown": 0},
        }
    if len(checks) > MAX_BATCH:
        return {
            "tool": "verify_many",
            "error": f"не более {MAX_BATCH} проверок за вызов (получено {len(checks)})",
            "total": 0, "results": [],
            "summary": {"confirmed": 0, "refuted": 0, "unknown": 0},
        }
    results = []
    summary = {"confirmed": 0, "refuted": 0, "unknown": 0}
    for i, item in enumerate(checks):
        if not isinstance(item, dict):
            fact = _unknown("", "", "present", "проверка должна быть объектом {check_type, target, claim?}")
        else:
            ct = (item.get("check_type") or "")
            tg = (item.get("target") or "")
            ct = ct.strip() if isinstance(ct, str) else ""
            tg = tg.strip() if isinstance(tg, str) else ""
            claim = item.get("claim", "present")
            claim = claim if isinstance(claim, str) else "present"
            tmo = item.get("timeout_s")
            fact = _verdict(ct, tg, claim, tmo)
        results.append({"index": i, **fact})
        summary[fact["verdict"]] = summary.get(fact["verdict"], 0) + 1
    return {
        "tool": "verify_many",
        "total": len(results),
        "results": results,
        "summary": summary,
    }


@mcp.tool(
    name="verify_receipt",
    description=(
        "Проверить Ed25519-квитанцию факта (поле receipt в ответе verify_fact/verify_many). "
        "fact: объект факта целиком. Возвращает verified (bool) и reason при ошибке. "
        "Если cryptography не установлен — verified false (alg none)."
    ),
)
def verify_receipt(fact: dict) -> dict:
    try:
        fact = dict(fact or {})
    except Exception:
        return {"tool": "verify_receipt", "verified": False, "reason": "fact должен быть объектом"}
    r = fact.get("receipt")
    if not isinstance(r, dict) or r.get("alg") != "ed25519":
        return {"tool": "verify_receipt", "verified": False, "reason": "receipt отсутствует или alg != ed25519 (возможно cryptography не установлен)"}
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
        pub = ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(r["pub"]))
        pub.verify(base64.b64decode(r["sig"]), _canon(fact))
        return {"tool": "verify_receipt", "verified": True, "reason": "подпись сходится"}
    except Exception as e:
        return {"tool": "verify_receipt", "verified": False, "reason": f"подпись не сходится ({type(e).__name__}: {e})"}


def _selftest() -> int:
    """CLI: python mcp_verify_server.py --selftest — без клиента, 0 = всё ок."""
    fails = []

    def chk(name, cond, detail):
        print(("  OK   " if cond else "  FAIL ") + name + " — " + str(detail)[:120])
        if not cond:
            fails.append(name)

    # порт открыт/закрыт
    sock = socket.socket(); sock.bind(("127.0.0.1", 0)); sock.listen(8); sock.settimeout(0.2)
    host, port = sock.getsockname(); addr = f"{host}:{port}"
    st = threading.Event()

    def accept_loop():
        while not st.is_set():
            try:
                c, _ = sock.accept(); c.close()
            except OSError:
                continue

    threading.Thread(target=accept_loop, daemon=True).start()
    try:
        f = _verdict("port", addr, "present")
        chk("port open -> confirmed", f.get("verdict") == "confirmed", f.get("verdict"))
        r = verify_receipt(f)
        chk("receipt verify ok", r.get("verified") is True, r.get("reason"))
        f2 = {**f, "verdict": "refuted"}
        r2 = verify_receipt(f2)
        chk("receipt tamper -> false", r2.get("verified") is False, r2.get("reason"))
        f3 = _verdict("port", "127.0.0.1:1", "present")
        chk("port closed -> refuted", f3.get("verdict") == "refuted", f3.get("verdict"))
    finally:
        st.set(); sock.close()

    f4 = _verdict("file", __file__, "present")
    chk("file exists -> confirmed", f4.get("verdict") == "confirmed", f4.get("verdict"))
    f5 = _verdict("file", ".", "present")
    chk("dir -> refuted", f5.get("verdict") == "refuted", f5.get("verdict"))
    f6 = _verdict("dns", "localhost", "present")
    chk("dns localhost -> confirmed", f6.get("verdict") == "confirmed", f6.get("verdict"))
    f7 = _verdict("port", "127.0.0.1:99999", "present")
    chk("bad input -> unknown", f7.get("verdict") == "unknown", f7.get("verdict"))
    m = verify_many([{"check_type": "file", "target": __file__},
                     {"check_type": "file", "target": "__no_such_file__.txt"},
                     {"check_type": "unknown", "target": "example.com"}])
    chk("verify_many total=3", m.get("total") == 3, m.get("total"))
    chk("verify_many summary", m.get("summary") == {"confirmed": 1, "refuted": 1, "unknown": 1}, str(m.get("summary")))

    print()
    if fails:
        print("SELFTEST FAILED: " + ", ".join(fails))
        return 1
    print("SELFTEST OK")
    return 0


# ---------------- оплата: тарифы, заказы, провайдеры эквайринга ----------------
PRICING = [
    {"id": "start", "title": "Старт", "calls": 100, "price_rub": 99},
    {"id": "work", "title": "Рабочий", "calls": 500, "price_rub": 399},
    {"id": "pro", "title": "Про", "calls": 2000, "price_rub": 1290},
]


def _pkg(package_id: str) -> dict | None:
    for p in PRICING:
        if p["id"] == package_id:
            return p
    return None


def _orders_path() -> str:
    return os.environ.get("MCP_VERIFY_ORDERS") or os.path.join(os.path.dirname(_keys_path()), "orders.json")


def _load_orders() -> dict:
    try:
        with open(_orders_path(), "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("orders"), dict):
            return data
    except Exception:
        pass
    return {"orders": {}}


def _save_orders(data: dict) -> None:
    p = _orders_path()
    os.makedirs(os.path.dirname(p), exist_ok=True)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, p)


def _add_credits(token: str, n: int) -> bool:
    """Начислить n вызовов на ключ клиента (после подтверждённой оплаты)."""
    p = _keys_path()
    data = _load_keys(p)
    rec = data["keys"].get(token)
    if rec is None:
        return False
    rec["credits"] = int(rec.get("credits", 0)) + int(n)
    _save_keys(data, p)
    return True


class _YooKassaProvider:
    """ЮKassa API v3 (Basic: shopId:secretKey; Idempotence-Key = id заказа)."""

    name = "yookassa"
    API = "https://api.yookassa.ru/v3"

    def __init__(self, shop_id: str, secret_key: str, return_url: str = ""):
        self.shop_id = shop_id
        self.secret_key = secret_key
        self.return_url = return_url

    def _request(self, method: str, path: str, payload: dict | None = None, idem: str = "") -> dict:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(self.API + path, data=data, method=method)
        auth = base64.b64encode(f"{self.shop_id}:{self.secret_key}".encode("utf-8")).decode("ascii")
        req.add_header("Authorization", "Basic " + auth)
        req.add_header("Content-Type", "application/json")
        if idem:
            req.add_header("Idempotence-Key", idem)
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.loads(r.read().decode("utf-8"))

    def create_payment(self, order: dict) -> dict:
        payload = {
            "amount": {"value": f"{float(order['price_rub']):.2f}", "currency": "RUB"},
            "capture": True,
            "confirmation": {"type": "redirect", "return_url": self.return_url or "https://example.com/thanks"},
            "description": f"mcp-verify: {order['calls']} вызовов (заказ {order['id']})",
            "metadata": {"order_id": order["id"]},
        }
        res = self._request("POST", "/payments", payload, idem=order["id"])
        return {
            "payment_id": res.get("id"),
            "payment_url": (res.get("confirmation") or {}).get("confirmation_url"),
            "status": res.get("status") or "pending",
        }

    def check_payment(self, payment_id: str) -> dict:
        return self._request("GET", f"/payments/{payment_id}")


class _FakeProvider:
    """Провайдер для тестов (env MCP_VERIFY_FAKE_PROVIDER=1): создаёт «оплату» без сети."""

    name = "fake"

    def create_payment(self, order: dict) -> dict:
        return {"payment_id": "fake_" + order["id"], "payment_url": "https://pay.example/fake/" + order["id"], "status": "pending"}

    def check_payment(self, payment_id: str) -> dict:
        oid = payment_id[len("fake_"):] if payment_id.startswith("fake_") else ""
        o = _load_orders()["orders"].get(oid)
        if not o:
            return {"id": payment_id, "status": "not_found"}
        val = o.get("fake_amount", o["price_rub"])
        return {
            "id": payment_id,
            "status": "succeeded",
            "amount": {"value": f"{float(val):.2f}", "currency": "RUB"},
            "metadata": {"order_id": oid},
        }


def _payment_provider():
    if os.environ.get("MCP_VERIFY_FAKE_PROVIDER") == "1":
        return _FakeProvider()
    sid = os.environ.get("YOOKASSA_SHOP_ID", "").strip()
    key = os.environ.get("YOOKASSA_SECRET_KEY", "").strip()
    if sid and key:
        return _YooKassaProvider(sid, key, os.environ.get("MCP_VERIFY_RETURN_URL", ""))
    return None


def _create_order(token: str, package_id: str) -> tuple[int, dict]:
    pkg = _pkg(package_id)
    if not pkg:
        return 400, {"error": "unknown_package", "packages": [p["id"] for p in PRICING]}
    provider = _payment_provider()
    if provider is None:
        return 503, {
            "error": "payment_not_configured",
            "message": "Оплата картой ещё не подключена (нет YOOKASSA_SHOP_ID/YOOKASSA_SECRET_KEY)",
        }
    order = {
        "id": "ord_" + secrets.token_hex(8),
        "token": token,
        "package": pkg["id"],
        "calls": pkg["calls"],
        "price_rub": pkg["price_rub"],
        "currency": "RUB",
        "status": "pending",
        "provider": provider.name,
        "payment_id": None,
        "payment_url": None,
        "created": datetime.datetime.now().astimezone().isoformat(),
    }
    try:
        res = provider.create_payment(order)
    except Exception as e:
        return 502, {"error": "provider_error", "message": f"{type(e).__name__}: {e}"}
    order.update({"payment_id": res.get("payment_id"), "payment_url": res.get("payment_url"), "status": res.get("status") or "pending"})
    orders = _load_orders()
    orders["orders"][order["id"]] = order
    _save_orders(orders)
    return 200, {
        "order_id": order["id"], "package": pkg["id"], "calls": pkg["calls"],
        "price_rub": pkg["price_rub"], "currency": "RUB", "status": order["status"],
        "payment_id": order["payment_id"], "payment_url": order["payment_url"],
    }


def _payment_notify(payload: dict) -> tuple[int, dict]:
    """Обработка HTTP-уведомления эквайринга (ЮKassa): payment.succeeded -> начислить вызовы."""
    event = str(payload.get("event", ""))
    obj = payload.get("object") if isinstance(payload.get("object"), dict) else {}
    payment_id = str(obj.get("id") or "")
    if not payment_id:
        return 400, {"error": "bad_notification"}
    if event != "payment.succeeded":
        return 200, {"ok": True, "ignored": event or "unknown_event"}
    orders = _load_orders()
    order = None
    for o in orders["orders"].values():
        if o.get("payment_id") == payment_id:
            order = o
            break
    if order is None:
        return 404, {"error": "order_not_found", "payment_id": payment_id}
    if order.get("status") == "paid":
        return 200, {"ok": True, "already_paid": True, "order_id": order["id"]}
    provider = _payment_provider()
    if provider is None:
        return 503, {"error": "payment_not_configured"}
    try:
        chk = provider.check_payment(payment_id)
    except Exception as e:
        return 502, {"error": "provider_check_error", "message": f"{type(e).__name__}: {e}"}
    if chk.get("status") != "succeeded":
        return 400, {"error": "payment_not_succeeded", "status": chk.get("status")}
    amount = chk.get("amount") if isinstance(chk.get("amount"), dict) else {}
    try:
        val = float(amount.get("value")) if amount.get("value") is not None else None
    except (TypeError, ValueError):
        val = None
    if val is not None and abs(val - float(order["price_rub"])) > 0.01:
        return 400, {"error": "amount_mismatch", "expected": order["price_rub"], "got": val}
    if not _add_credits(order["token"], int(order["calls"])):
        return 404, {"error": "key_not_found"}
    order["status"] = "paid"
    order["paid_at"] = datetime.datetime.now().astimezone().isoformat()
    _save_orders(orders)
    return 200, {"ok": True, "order_id": order["id"], "calls_added": order["calls"]}


def _pricing_html() -> str:
    rows = "".join(
        f"<tr><td>{p['title']}</td><td>{p['calls']} вызовов</td><td>{p['price_rub']} ₽</td>"
        f"<td>{p['price_rub'] / p['calls']:.2f} ₽/вызов</td></tr>"
        for p in PRICING
    )
    return (
        "<!doctype html><html lang='ru'><head><meta charset='utf-8'><title>mcp-verify — тарифы</title>"
        "<style>body{font-family:Segoe UI,Arial,sans-serif;max-width:720px;margin:40px auto;padding:0 16px;color:#222}"
        "table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ddd;padding:8px;text-align:left}"
        "h1{font-size:24px}</style></head><body>"
        "<h1>mcp-verify-server — тарифы</h1>"
        "<p>Проверка состояния среды для ИИ-агентов: порт, HTTP, DNS; вердикт confirmed / refuted / unknown.</p>"
        "<table><tr><th>Пакет</th><th>Вызовов</th><th>Цена</th><th>За вызов</th></tr>" + rows + "</table>"
        "<p>Один вызов — это один вызов инструмента (verify_many до 20 проверок считается за 1). "
        "Оплата картой РФ (ЮKassa), ключ — Bearer-токен, остаток — GET /v1/me.</p>"
        "</body></html>"
    )


# ---------------- HTTP-режим: streamable HTTP + ключи Bearer + пакеты вызовов ----------------
MAX_HTTP_BODY = 2 * 1024 * 1024  # 2 МБ на запрос


async def _asgi_json(send, status: int, obj: dict, extra_headers: dict | None = None) -> None:
    body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    headers = [
        (b"content-type", b"application/json; charset=utf-8"),
        (b"content-length", str(len(body)).encode()),
    ]
    for k, v in (extra_headers or {}).items():
        headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


async def _asgi_html(send, status: int, text: str) -> None:
    body = text.encode("utf-8")
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"text/html; charset=utf-8"), (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})


class _HttpGuard:
    """ASGI-обёртка HTTP-режима.

    Без ключа: /healthz, /v1/pricing, /pricing (страница тарифов), /v1/payments/notify (вебхук эквайринга,
    проверяется через API провайдера). Остальное — Bearer-ключ из keys.json.
    POST /mcp со `tools/call` списывает 1 вызов (после ответа < 400); пакет исчерпан — 402.
    /v1/me — остаток пакета; POST /v1/orders — заказ на пакет вызовов (ссылка на оплату).
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "") or ""
        method = (scope.get("method", "GET") or "GET").upper()
        hdrs = {}
        for k, v in scope.get("headers", []):
            hdrs[k.decode("latin-1").lower()] = v.decode("latin-1")

        if path == "/healthz":
            await _asgi_json(send, 200, {"status": "ok", "service": "mcp-verify", "version": VERSION, "transport": "http"})
            return

        if path == "/v1/pricing" and method == "GET":
            await _asgi_json(send, 200, {"currency": "RUB", "packages": PRICING})
            return

        if path == "/pricing" and method == "GET":
            await _asgi_html(send, 200, _pricing_html())
            return

        body = b""
        consumed = False
        if method in ("POST", "PUT", "PATCH"):
            consumed = True
            while True:
                msg = await receive()
                if msg.get("type") == "http.disconnect":
                    return
                if msg.get("type") != "http.request":
                    continue
                body += msg.get("body", b"")
                if len(body) > MAX_HTTP_BODY:
                    await _asgi_json(send, 413, {"error": "payload_too_large"})
                    return
                if not msg.get("more_body", False):
                    break

        if path == "/v1/payments/notify" and method == "POST":
            try:
                payload = json.loads(body.decode("utf-8") or "{}")
                if not isinstance(payload, dict):
                    raise ValueError("not an object")
            except Exception:
                await _asgi_json(send, 400, {"error": "bad_json"})
                return
            status, out = _payment_notify(payload)
            await _asgi_json(send, status, out)
            return

        auth = hdrs.get("authorization", "")
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else hdrs.get("x-api-key", "").strip()
        rec = _load_keys().get("keys", {}).get(token) if token else None
        if not token or rec is None:
            await _asgi_json(send, 401, {"error": "unauthorized", "hint": "нужен заголовок Authorization: Bearer <ключ>"},
                            {"www-authenticate": "Bearer"})
            return

        if path == "/v1/me" and method == "GET":
            await _asgi_json(send, 200, {
                "plan": rec.get("plan"),
                "credits_left": int(rec.get("credits", 0)),
                "used": int(rec.get("used", 0)),
            })
            return

        if path == "/v1/orders" and method == "POST":
            try:
                reqd = json.loads(body.decode("utf-8") or "{}")
                package_id = str(reqd.get("package") or "") if isinstance(reqd, dict) else ""
            except Exception:
                package_id = ""
            status, out = _create_order(token, package_id)
            await _asgi_json(send, status, out)
            return

        charge = False
        if method == "POST" and path.rstrip("/") == "/mcp":
            try:
                rpc = json.loads(body.decode("utf-8"))
                charge = isinstance(rpc, dict) and rpc.get("method") == "tools/call"
            except Exception:
                charge = False
        if charge and int(rec.get("credits", 0)) <= 0:
            await _asgi_json(send, 402, {
                "error": "payment_required",
                "message": "Пакет вызовов исчерпан — пополните пакет",
                "plan": rec.get("plan"),
                "credits_left": 0,
            })
            return

        replayed = {"done": False}

        async def replay():
            if not replayed["done"]:
                replayed["done"] = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        state = {"charged": False}

        async def wrapped_send(message):
            if message.get("type") == "http.response.start":
                status = int(message.get("status", 500))
                if charge and status < 400 and not state["charged"]:
                    state["charged"] = True
                    _spend_key(token, 1)
            await send(message)

        await self.app(scope, replay if consumed else receive, wrapped_send)


def create_http_app(host: str = "127.0.0.1", streamable_http_path: str = "/mcp", stateless_http: bool = True):
    """ASGI-приложение HTTP-режима (streamable HTTP + guard)."""
    app = mcp.streamable_http_app(
        streamable_http_path=streamable_http_path,
        stateless_http=stateless_http,
        json_response=True,
        host=host,
    )
    return _HttpGuard(app)


def run_http(host: str = "127.0.0.1", port: int = 8000, allow_private: bool = False,
             allow_local_checks: bool = False, stateless_http: bool = True, log_level: str = "info") -> None:
    MODE["http"] = True
    MODE["allow_private"] = allow_private
    MODE["allow_local_checks"] = allow_local_checks
    import uvicorn

    app = create_http_app(host=host, stateless_http=stateless_http)
    uvicorn.run(app, host=host, port=port, log_level=log_level)


def _main(argv: list[str]) -> int:
    if "--selftest" in argv:
        return _selftest()
    if "--new-key" in argv:
        i = argv.index("--new-key")
        try:
            plan = argv[i + 1]
            credits = int(argv[i + 2])
        except Exception:
            print("использование: --new-key PLAN CREDITS   (например: --new-key free 1000)")
            return 2
        token = _new_key(plan, credits)
        print(f"ключ выдан: plan={plan}, credits={credits}, файл={_keys_path()}")
        print(token)
        return 0
    if "--http" in argv:
        host, port, log_level = "127.0.0.1", 8000, "info"
        for i, a in enumerate(argv):
            if a == "--host" and i + 1 < len(argv):
                host = argv[i + 1]
            elif a == "--port" and i + 1 < len(argv):
                try:
                    port = int(argv[i + 1])
                except ValueError:
                    print("--port должен быть числом")
                    return 2
            elif a == "--log-level" and i + 1 < len(argv):
                log_level = argv[i + 1]
        run_http(
            host=host,
            port=port,
            allow_private="--allow-private-targets" in argv,
            allow_local_checks="--allow-local-checks" in argv,
            log_level=log_level,
        )
        return 0
    mcp.run(transport="stdio")
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
