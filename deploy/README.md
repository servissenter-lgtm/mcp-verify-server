# Деплой mcp-verify-server (HTTP-режим) — пошагово

Цель: сервер доступен из интернета по HTTPS, ключи клиентов — бесплатные пакеты вызовов (вариант А).

Что нужно заранее:
- **VPS** с Ubuntu 22.04/24.04 (1 vCPU, 1 ГБ RAM хватает), SSH-доступ;
- **домен** (например, `api.example.ru`) — A-запись указывает на IP VPS;
- ключи клиентов хранятся в `/etc/mcp-verify/keys.json` (в git не кладём!).

## 1. Подготовка VPS

```bash
# на VPS, от root
apt update && apt install -y python3-venv python3-pip git caddy
useradd --system --home /opt/mcp-verify --shell /usr/sbin/nologin mcpverify
mkdir -p /opt/mcp-verify /etc/mcp-verify
```

Скопировать репозиторий (или только `mcp_verify_server.py`):

```bash
cd /opt && git clone https://github.com/servissenter-lgtm/mcp-verify-server.git
cp mcp-verify-server/mcp_verify_server.py /opt/mcp-verify/
python3 -m venv /opt/mcp-verify/venv
/opt/mcp-verify/venv/bin/pip install "mcp>=2" cryptography uvicorn
chown -R mcpverify:mcpverify /opt/mcp-verify /etc/mcp-verify
```

## 2. Ключи клиентов

```bash
# выдать бесплатный пакет: 500 вызовов
sudo -u mcpverify MCP_VERIFY_KEYS=/etc/mcp-verify/keys.json \
  /opt/mcp-verify/venv/bin/python /opt/mcp-verify/mcp_verify_server.py --new-key free 500
# -> "ключ выдан: plan=free, credits=500 ..." и строка mv_... — это ключ для клиента
```

Ещё ключи — той же командой (ключ `trial 100`, `partner 5000` и т.п.). Файл `keys.json` — бэкапить.

## 3. Служба systemd

```bash
cp deploy/mcp-verify.service /etc/systemd/system/mcp-verify.service
systemctl daemon-reload
systemctl enable --now mcp-verify
systemctl status mcp-verify          # active (running)
curl -s http://127.0.0.1:8000/healthz   # {"status":"ok",...}
```

## 4. HTTPS (Caddy — сертификат сам, бесплатно)

В `deploy/Caddyfile` заменить домен на свой и скопировать:

```bash
cp deploy/Caddyfile /etc/caddy/Caddyfile    # api.example.ru { reverse_proxy 127.0.0.1:8000 }
systemctl reload caddy
```

Проверка снаружи:

```bash
curl -s https://api.example.ru/healthz
# без ключа MCP → 401
curl -s -o /dev/null -w "%{http_code}\n" -X POST https://api.example.ru/mcp \
  -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
# с ключом → 200
curl -s -X POST https://api.example.ru/mcp \
  -H "Authorization: Bearer mv_..." -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"1"}}}'
```

## Вариант в Docker (если Docker на VPS)

```bash
cd deploy
docker build -f deploy/Dockerfile -t mcp-verify .    # либо из корня репо: docker build -f deploy/Dockerfile -t mcp-verify .
docker run -d --name mcp-verify -p 127.0.0.1:8000:8000 -v mcpverify_data:/data mcp-verify
docker exec mcp-verify python /app/mcp_verify_server.py --new-key free 500
```

Порт наружу не открываем — только `127.0.0.1:8000`, снаружи — Caddy (443).

## Что сказать клиенту

- Адрес: `https://<домен>/mcp` (Streamable HTTP)
- Заголовок: `Authorization: Bearer <ключ>`
- Пакет: например `free` — 500 вызовов (каждый `tools/call` = 1 вызов, `verify_many` до 20 проверок = 1 вызов)
- Проверить остаток: `GET https://<домен>/v1/me` с тем же заголовком
- В HTTP-режиме доступны `port` / `http` / `dns` (только публичные адреса); `file`/`process` включены только
  на сервере для своего контура флагами `--allow-private-targets` / `--allow-local-checks`

## Обновление

```bash
cd /opt/mcp-verify && git pull   # или копировать новый mcp_verify_server.py
systemctl restart mcp-verify
python test_http_server.py && python test_mcp_verify.py
```
