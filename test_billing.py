# -*- coding: utf-8 -*-
"""test_billing.py — тест-кейсы оплаты (тарифы, заказы, вебхук эквайринга, начисление вызовов).

Провайдер подменён тестовым (MCP_VERIFY_FAKE_PROVIDER=1), без сети.
Проверяем: /v1/pricing и /pricing без ключа; заказ POST /v1/orders (нужен ключ);
вебхук /v1/payments/notify без ключа подтверждает платёж через провайдера и начисляет вызовы;
повторный вебхук идемпотентен; чужие платежи и несовпадение суммы отвергаются;
без настроенного эквайринга заказ → 503 payment_not_configured.

Запуск:
  python test_billing.py
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

import test_http_server as th

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "mcp_verify_server.py")


def http_text(url: str) -> tuple[int, str, str]:
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.headers.get("content-type", ""), r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, "", e.read().decode("utf-8", "replace")


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="mv_bill_")
    keys_file = os.path.join(tmp, "keys.json")
    orders_file = os.path.join(tmp, "orders.json")
    th.write_keys(keys_file, {
        "tok_buyer": {"plan": "free", "credits": 10, "used": 0},
        "tok_other": {"plan": "free", "credits": 5, "used": 0},
    })
    env = dict(os.environ)
    env["MCP_VERIFY_KEYS"] = keys_file
    env["MCP_VERIFY_ORDERS"] = orders_file
    env["MCP_VERIFY_FAKE_PROVIDER"] = "1"
    env.pop("YOOKASSA_SHOP_ID", None)
    env.pop("YOOKASSA_SECRET_KEY", None)

    port = th.free_port()
    base = f"http://127.0.0.1:{port}"
    srv = subprocess.Popen([sys.executable, SERVER, "--http", "--port", str(port), "--log-level", "warning"],
                           cwd=HERE, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        up = th.wait_health(port)
        th.check("сервер (тестовый провайдер) поднялся", up, f"port={port}")
        if not up:
            if srv.stdout:
                print(srv.stdout.read().decode("utf-8", "replace")[:800])
            return 1

        st, body = th.http("GET", base + "/v1/pricing")
        ids = [p.get("id") for p in body.get("packages", [])]
        th.check("/v1/pricing без ключа: 3 пакета", st == 200 and ids == ["start", "work", "pro"] and body.get("currency") == "RUB",
                 f"status={st} ids={ids}")

        st, ctype, html = http_text(base + "/pricing")
        th.check("GET /pricing — HTML-страница тарифов", st == 200 and "text/html" in ctype and "тарифы" in html,
                 f"status={st} ctype={ctype}")

        st, body = th.http("POST", base + "/v1/orders", {"package": "work"})
        th.check("POST /v1/orders без ключа → 401", st == 401, f"status={st}")

        st, body = th.http("POST", base + "/v1/orders", {"package": "work"}, token="tok_buyer")
        order_id = body.get("order_id", "")
        payment_id = body.get("payment_id", "")
        th.check("заказ 'work' создан: 500 вызовов за 399 ₽, есть ссылка на оплату",
                 st == 200 and order_id.startswith("ord_") and body.get("calls") == 500 and body.get("price_rub") == 399
                 and payment_id.startswith("fake_") and bool(body.get("payment_url")),
                 f"status={st} body={str(body)[:200]}")

        st, body = th.http("GET", base + "/v1/me", token="tok_buyer")
        th.check("до оплаты кредиты не начислены (10)", st == 200 and body.get("credits_left") == 10, str(body))

        st, body = th.http("POST", base + "/v1/payments/notify", {"event": "payment.succeeded", "object": {"id": payment_id}})
        th.check("вебхук payment.succeeded → начислено 500", st == 200 and body.get("ok") is True and body.get("calls_added") == 500,
                 f"status={st} body={str(body)[:200]}")

        st, body = th.http("GET", base + "/v1/me", token="tok_buyer")
        th.check("после оплаты кредитов 510", st == 200 and body.get("credits_left") == 510, str(body))

        st, body = th.http("POST", base + "/v1/payments/notify", {"event": "payment.succeeded", "object": {"id": payment_id}})
        th.check("повторный вебхук идемпотентен", st == 200 and body.get("already_paid") is True, f"status={st} body={str(body)[:150]}")
        st, body = th.http("GET", base + "/v1/me", token="tok_buyer")
        th.check("кредиты не задвоились (510)", st == 200 and body.get("credits_left") == 510, str(body))

        st, body = th.http("POST", base + "/v1/payments/notify", {"event": "payment.succeeded", "object": {"id": "fake_ord_unknown"}})
        th.check("чужой платёж → 404 order_not_found", st == 404 and body.get("error") == "order_not_found", f"status={st} body={str(body)[:150]}")

        st, body = th.http("POST", base + "/v1/payments/notify", {"event": "payment.canceled", "object": {"id": payment_id}})
        th.check("событие payment.canceled игнорируется (200)", st == 200 and bool(body.get("ignored")), f"status={st} body={str(body)[:150]}")

        st, body = th.http("POST", base + "/v1/payments/notify", {"event": "payment.succeeded", "object": {}})
        th.check("вебхук без id платежа → 400", st == 400, f"status={st}")

        st, body = th.http("POST", base + "/v1/orders", {"package": "nope"}, token="tok_buyer")
        th.check("неизвестный пакет → 400 unknown_package", st == 400 and body.get("error") == "unknown_package", f"status={st} body={str(body)[:150]}")

        # несовпадение суммы: тестовый провайдер «сообщает» сумму 1 ₽ вместо 99 ₽
        st, body = th.http("POST", base + "/v1/orders", {"package": "start"}, token="tok_other")
        oid2, pid2 = body.get("order_id", ""), body.get("payment_id", "")
        data = json.load(open(orders_file, encoding="utf-8"))
        data["orders"][oid2]["fake_amount"] = 1
        json.dump(data, open(orders_file, "w", encoding="utf-8"), ensure_ascii=False)
        st, body = th.http("POST", base + "/v1/payments/notify", {"event": "payment.succeeded", "object": {"id": pid2}})
        th.check("сумма не сходится → 400 amount_mismatch", st == 400 and body.get("error") == "amount_mismatch", f"status={st} body={str(body)[:150]}")
        st, body = th.http("GET", base + "/v1/me", token="tok_other")
        th.check("при несовпадении суммы кредиты не начислены (5)", st == 200 and body.get("credits_left") == 5, str(body))

        # купленные вызовы работают: tools/call списывает 1
        st, body = th.mcp_call(port, "tok_buyer", "verify_fact", {"check_type": "dns", "target": "example.com"})
        fact = th.tool_payload(body)
        th.check("купленные вызовы работают: verify_fact dns", st == 200 and fact.get("verdict") == "confirmed",
                 f"status={st} verdict={fact.get('verdict')}")
        st, body = th.http("GET", base + "/v1/me", token="tok_buyer")
        th.check("списан 1 вызов (509)", st == 200 and body.get("credits_left") == 509, str(body))
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=5)
        except Exception:
            srv.kill()

    # --- без настроенного эквайринга: заказ → 503 payment_not_configured ---
    env2 = dict(env)
    env2.pop("MCP_VERIFY_FAKE_PROVIDER", None)
    port2 = th.free_port()
    srv2 = subprocess.Popen([sys.executable, SERVER, "--http", "--port", str(port2), "--log-level", "warning"],
                            cwd=HERE, env=env2, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        up = th.wait_health(port2)
        th.check("сервер без провайдера поднялся", up, f"port={port2}")
        if up:
            st, body = th.http("POST", f"http://127.0.0.1:{port2}/v1/orders", {"package": "start"}, token="tok_buyer")
            th.check("без эквайринга заказ → 503 payment_not_configured", st == 503 and body.get("error") == "payment_not_configured",
                     f"status={st} body={str(body)[:150]}")
    finally:
        srv2.terminate()
        try:
            srv2.wait(timeout=5)
        except Exception:
            srv2.kill()

    print()
    if th.FAILS:
        print("FAILED: " + ", ".join(th.FAILS))
        return 1
    print("BILLING TESTS OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
