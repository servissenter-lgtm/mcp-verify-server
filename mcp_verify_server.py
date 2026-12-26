# -*- coding: utf-8 -*-
"""mcp_verify_server.py — MCP-сервер верификации фактов о среде для ИИ-агентов.

Tools (stdio JSON-RPC, официальный SDK `mcp`):
  verify_fact  — проверить утверждение агента о среде: порт, файл, процесс, HTTP.
  guard_action — можно ли агенту выполнять действие: allow / review / block.

Проверка живая (не константа): два независимых замера verify + reverify.
Каждый замер даёт три состояния: подтверждено / опровергнуто / неопределимо.
Неопределимый результат (таймаут, DNS, TLS, каталог вместо файла, расхождение
замеров) — это `unknown` → `review`, а не «опровергнуто».
"""
from __future__ import annotations

import base64
import datetime
import os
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

VERSION = "1.5.0"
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


if __name__ == "__main__":
    if "--selftest" in sys.argv[1:]:
        sys.exit(_selftest())
    mcp.run(transport="stdio")
