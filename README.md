# MCP Heimdall
### Agent Tool-Call Security & Interception Proxy

MCP Heimdall is a Python-based security gateway designed to inspect, validate and control JSON-RPC tool requests in controlled AI agent environments.

## Project Objectives

- Intercept AI agent tool calls.
- Validate JSON-RPC requests.
- Enforce tool-level permissions.
- Detect unauthorized tool execution.
- Detect tool definition changes and simulated rug pulls.
- Detect duplicate tool names.
- Restrict filesystem access.
- Reduce agent tool execution blast radius.
- Maintain security audit logs.

## Architecture

AI Agent → MCP Heimdall Proxy → Controlled MCP Server

The proxy acts as a security enforcement layer between the requesting agent and the tool server.

## Security Controls

1. JSON-RPC request validation.
2. Tool allowlisting.
3. Role-based authorization.
4. Strict argument validation.
5. SHA-256 tool definition fingerprinting.
6. Tool catalog integrity verification.
7. Security audit logging.

## Technology Stack

- Python
- FastAPI
- HTTPX
- Uvicorn
- Pytest
- GitHub Actions

## Installation

```bash
git clone https://github.com/IanTrevorBrian/Heimdall.git
cd heimdall

python3 -m venv .venv
source .venv/bin/activate

pip install -r requirements.txt
```

## Running the Lab

Start the simulated upstream server:

```bash
uvicorn mcp_sentinel.upstream:app --port 8001
```

Start the proxy in a separate terminal:

```bash
uvicorn mcp_sentinel.proxy:app --port 8000
```

Send agent requests to the proxy on port 8000.

## Testing

```bash
pytest -v
```
or

```bash
python -m pytest -v
```

## Security Scope

This initial version uses a controlled JSON-RPC environment with simulated tools. It does not execute operating-system commands or access real user files.

The project is intended for authorized security research and educational testing.

## Current Limitations

- Limited JSON-RPC method support.
- Demo identity headers are not production authentication.
- No full MCP SDK integration yet.
- No production transport authentication.
- Tool fingerprints do not detect unchanged metadata with malicious server code.

## Future Development

- Full MCP protocol integration.
- Real agent integration.
- Cross-server tool shadowing detection.
- OAuth 2.0 authorization.
- Server identity verification.
- Runtime behavioural monitoring.
- Human approval for sensitive actions.
- HTML security dashboard.
- Advanced blast-radius analysis.

## Author

Brian

## License

MIT License