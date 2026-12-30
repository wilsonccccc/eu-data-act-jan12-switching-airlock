"""Stdio and Streamable HTTP (/mcp) MCP server."""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import sys
from typing import Any

from eu_data_act_jan12_switching_airlock import __version__

TOOLS: list[dict[str, Any]] = json.loads('[{"name": "eu_data_act_jan12_switching_airlock_validate_record", "description": "Validate one JSON record offline against BIG-04 deterministic rules with fix_hint remediation.", "annotations": {"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}, "inputSchema": {"type": "object", "properties": {"record": {"type": "object"}}, "required": ["record"]}, "x_error_remediation": {"fix_hint": "Provide all required BIG-04 record fields matching deterministic ruleset thresholds.", "example_valid_input": {"record": {"record_id": "REC-001", "status": "valid"}}}}, {"name": "eu_data_act_jan12_switching_airlock_batch_audit", "description": "Audit a batch of BIG-04 records offline and emit structured validation findings.", "annotations": {"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}, "inputSchema": {"type": "object", "properties": {"records": {"type": "array", "items": {"type": "object"}}}, "required": ["records"]}, "x_error_remediation": {"fix_hint": "Submit a non-empty array of JSON record objects matching the ruleset schema.", "example_valid_input": {"records": [{"record_id": "REC-001", "status": "valid"}]}}}, {"name": "eu_data_act_jan12_switching_airlock_list_rules", "description": "Return deterministic BIG-04 ruleset definitions, severity levels, and thresholds.", "annotations": {"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}, "inputSchema": {"type": "object", "properties": {}}}]')


def _load_engine() -> tuple[dict[str, Any], Any, Any]:
    from eu_data_act_jan12_switching_airlock.engine import RULESET, audit_batch, validate_record
    return RULESET, validate_record, audit_batch


def handle_rpc(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 MCP request offline."""
    method = str(msg.get("method") or "")
    req_id = msg.get("id")
    params = msg.get("params") or {}
    if method.startswith("notifications/"):
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "eu-data-act-jan12-switching-airlock", "version": __version__},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        ruleset, validate_record_fn, audit_batch_fn = _load_engine()
        tname = params.get("name")
        targs = params.get("arguments") or {}
        if tname == "eu_data_act_jan12_switching_airlock_validate_record":
            payload = validate_record_fn(targs.get("record") or {})
        elif tname == "eu_data_act_jan12_switching_airlock_batch_audit":
            payload = audit_batch_fn(targs.get("records") or [])
        elif tname == "eu_data_act_jan12_switching_airlock_list_rules":
            payload = ruleset
        else:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Unknown tool"}}
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"content": [{"type": "text", "text": json.dumps(payload)}], "isError": False},
        }
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}}


def _run_http(*, host: str, port: int) -> int:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/health":
                raw = json.dumps({"status": "ok", "version": __version__}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            if self.path != "/mcp":
                self.send_response(404)
                self.end_headers()
                return
            length = min(1048576, max(0, int(self.headers.get("Content-Length", "0"))))
            msg = json.loads(self.rfile.read(length).decode("utf-8"))
            resp = handle_rpc(msg) or {"jsonrpc": "2.0", "result": {}}
            raw = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = HTTPServer((host, port), Handler)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


def main(argv: list[str] | None = None) -> int:
    """Start MCP server in stdio or localhost HTTP mode."""
    parser = argparse.ArgumentParser(prog="eu-data-act-jan12-switching-airlock", description="MCP server")
    parser.add_argument("--list", action="store_true", help="List MCP tools JSON")
    parser.add_argument("--transport", choices=("stdio", "http"), default="stdio")
    parser.add_argument("--host", default="localhost")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)
    if args.list:
        print(json.dumps({"tools": TOOLS}, indent=2))
        return 0
    if args.transport == "http":
        return _run_http(host=args.host, port=args.port)
    for line in sys.stdin:
        if not line.strip():
            continue
        resp = handle_rpc(json.loads(line))
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
