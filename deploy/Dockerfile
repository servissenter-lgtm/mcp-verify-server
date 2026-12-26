FROM python:3.12-slim

WORKDIR /app

RUN pip install --no-cache-dir "mcp>=2" cryptography uvicorn

COPY mcp_verify_server.py /app/mcp_verify_server.py

ENV MCP_VERIFY_KEYS=/data/keys.json
VOLUME ["/data"]
EXPOSE 8000

CMD ["python", "/app/mcp_verify_server.py", "--http", "--host", "0.0.0.0", "--port", "8000", "--log-level", "warning"]
