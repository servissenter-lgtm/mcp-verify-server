# mcp-verify-server

Version 1.6.0 — MCP server for **environment state checks** — gives AI agents an external signal
before they act. Checks TCP port, file, OS process and HTTP endpoint; runs
verify + reverify (double measurement) and returns a verdict with evidence.

**Checks:** TCP port · file · OS process · HTTP endpoint · DNS name
**Verdict:** `confirmed` / `refuted` / `unknown` (verify + reverify, confidence 0.95 / 0.5)
**Guard:** `allow` / `review` / `block` + `why` + nested `fact` (with `evidence`)
**Transports:** stdio (local, free) · streamable HTTP (`--http`, Bearer key + call packages)

**Not:** counterparty/EGRYUL verification · 1C/CRM replacement · payment gateway by itself
(HTTP mode only meters call packages; card acquiring is a separate integration).

## Tools

| Tool | Input | Output |
|---|---|---|
| `verify_fact` | `check_type` (`port` / `file` / `process` / `http` / `dns`), `target`, `claim` (`present` default, or `absent`), optional `timeout_s` (0.2–30 s per probe) | `verdict` (`confirmed` / `refuted` / `unknown`), `observed` (`present` / `absent` / `unknown`), `confidence`, `verify`, `reverify`, `evidence`, `cost_s`, `source` |
| `guard_action` | `action`, `check_type`, `target`, `claim`, optional `timeout_s` | `verdict` (`allow` / `review` / `block`), `confidence`, `why`, nested `fact` |
| `verify_many` | `checks`: list of up to 20 `{check_type, target, claim?, timeout_s?}` | `total`, `results` (each `verdict`, `observed`, `confidence`, `evidence`, `cost_s`, `receipt`), `summary` (`confirmed` / `refuted` / `unknown`) |
| `verify_receipt` | `fact`: object from verify_fact/verify_many | `verified` (bool), `reason` — checks the Ed25519 receipt signature (key in `~/.config/mcp-verify-server/receipt-key`, created on first run; requires `cryptography`) |

Verdict rules:

- both measurements (verify + reverify) agree and support the claim → `confirmed` (confidence 0.95) → `allow`;
- both measurements refute the claim → `refuted` (confidence 0.95) → `block`;
- measurements disagree, input is invalid, or the result is indeterminate (timeout, DNS, TLS error,
  directory instead of a file, tool probe failure) → `unknown` → `review`.

Notes on probes:

- `file` checks a regular file only — a directory is not a file;
- `http` requires a full URL (`http://...` or `https://...`); HTTP 4xx/5xx and connection refusal are `refuted`,
  while timeout/DNS/TLS errors are `unknown`;
- `port` treats connection refusal as `refuted` and timeout as `unknown`;
  both `host:port` and IPv6 `[адрес]:порт` are accepted;
- `timeout_s` (optional, 0.2–30 s) overrides per-probe timeout; an out-of-range value yields `unknown`;
- `dns` resolves the host name: resolvable → `present`, name not found (NXDOMAIN) → `absent`,
  other DNS errors → `unknown`.

## What it does NOT do

- It does **not** verify arbitrary facts or counterparties (EGRYUL/FNS, etc.).
  That requires an external data source; this server only checks **environment state**
  visible to the running process.
- It does **not** replace 1C/CRM or any business system.
- stdio transport cannot charge per call; charging/metering exists only in HTTP mode
  (call packages per key, 402 when exhausted).

## Install

```bash
pip install "mcp>=2"
python mcp_verify_server.py
```

## HTTP mode (streamable HTTP, call packages)

```bash
# 1) issue a client key: plan name and call package (credits)
python mcp_verify_server.py --new-key free 1000
#    -> "ключ выдан..." + token mv_... ; stored in ~/.config/mcp-verify-server/keys.json

# 2) start the server
python mcp_verify_server.py --http --host 127.0.0.1 --port 8000
```

- MCP endpoint: `POST http://127.0.0.1:8000/mcp` (Streamable HTTP, stateless, JSON responses)
- `GET /healthz` — no key: `{"status":"ok","service":"mcp-verify","version":"1.6.0"}`
- `GET /v1/me` — with key: `{"plan": ..., "credits_left": ..., "used": ...}`
- Auth: `Authorization: Bearer <key>` (token from `--new-key`; `keys.json` may also be set via `MCP_VERIFY_KEYS`)
- Metering: each `tools/call` request spends 1 credit (a whole `verify_many` batch counts as 1);
  when the package is exhausted the server answers HTTP 402 `payment_required`.
  `initialize` and `tools/list` are free.
- HTTP-mode policy (on by default): `file` and `process` checks are disabled
  (they would inspect the server host itself) and `port`/`http`/`dns` targets that resolve to
  loopback/private/link-local addresses are refused (`unknown`, evidence explains why — SSRF guard).
  For your own private network run with `--allow-private-targets` and/or `--allow-local-checks`.

Notes: keys/credits are stored in a local JSON file (simple metering, no payment integration);
for production put the server behind a reverse proxy with TLS.

## MCP client config (stdio)

```json
{
  "mcpServers": {
    "verify-server": {
      "command": "python",
      "args": ["C:\\path\\to\\mcp_verify_server.py"]
    }
  }
}
```

## Tests

```bash
python test_mcp_verify.py      # stdio, real MCP client -> ВСЕ ПРОВЕРКИ ПРОШЛИ (12 cases)
python test_http_server.py     # HTTP mode: auth, metering, 402, policy flags -> HTTP TESTS OK
python mcp_verify_server.py --selftest
```

Twelve stdio test cases via a real MCP client (plus `--selftest` CLI): `tools/list`; open TCP port → `confirmed` / `allow`;
closed TCP port → `refuted` / `block`; existing and missing file → `confirmed` / `refuted` → `block`;
claim=absent; directory instead of a file; HTTP 200 / 404 / invalid URL; process check;
IPv6 `[::1]:port` and `timeout_s`; batch `verify_many`; DNS name check; receipt verify (confirm/tamper);
invalid input → `review`. HTTP tests: `/healthz` without key, 401 without key, `initialize`/`tools/list`,
credits spend and 402 on exhaustion, `--new-key`, SSRF/local-checks policy and the flags that lift it.

## License

MIT (see `LICENSE`).
