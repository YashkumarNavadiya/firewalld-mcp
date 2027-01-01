from __future__ import annotations

import argparse
import contextvars
import json
import logging
import os
import shutil
import subprocess
import sys
from typing import Any

from firewalld_mcp.http_transport import serve_http

logger = logging.getLogger("firewalld_mcp")


TOOLS: list[dict[str, Any]] = [
    {
        "name": "firewalld_status",
        "description": "Check firewall-cmd availability and daemon state",
        "inputSchema": {
            "type": "object",
            "properties": {}
        }
    },
    {
        "name": "firewalld_ops",
        "description": "Manage firewalld: list_all_zones, get_active_zones, get_default_zone, set_default_zone, list_ports, list_services, list_rich_rules, add_port, remove_port, add_service, remove_service, add_rich_rule, remove_rich_rule, add_forward_port, query_masquerade, reload",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "list_all_zones",
                        "get_active_zones",
                        "get_default_zone",
                        "set_default_zone",
                        "list_ports",
                        "list_services",
                        "list_rich_rules",
                        "add_port",
                        "remove_port",
                        "add_service",
                        "remove_service",
                        "add_rich_rule",
                        "remove_rich_rule",
                        "add_forward_port",
                        "query_masquerade",
                        "reload"
                    ]
                },
                "params": {
                    "type": "object",
                    "default": {}
                }
            },
            "required": [
                "action"
            ]
        }
    }
]


def _fw_bin() -> str:
    found = shutil.which("firewall-cmd")
    if not found:
        raise RuntimeError("'firewall-cmd' not found in PATH")
    return found


_DRY_RUN: contextvars.ContextVar[bool] = contextvars.ContextVar("_DRY_RUN", default=False)


def _run_fw(args: list[str]) -> str:
    if _DRY_RUN.get():
        return json.dumps({"dry_run": True, "command": ["firewall-cmd", *args]})
    proc = subprocess.run([_fw_bin(), *args], capture_output=True, text=True, timeout=20, check=False)  # nosec B603 - validated list without shell=True
    if proc.returncode != 0:
        raise RuntimeError(f"firewall-cmd {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def _dispatch_tool(name: str, args: dict[str, Any]) -> Any:
    dry = bool(args.get("dry_run") or (isinstance(args.get("params"), dict) and args["params"].get("dry_run")))
    tok = _DRY_RUN.set(dry)
    try:
        return _dispatch_tool_inner(name, args)
    finally:
        _DRY_RUN.reset(tok)


def _dispatch_tool_inner(name: str, args: dict[str, Any]) -> Any:
    if name == "firewalld_status":
        fw = shutil.which("firewall-cmd")
        state = _run_fw(["--state"]) if fw else None
        return {"firewall_cmd": fw, "state": state}
    if name == "firewalld_ops":
        act = args["action"]
        p = args.get("params", {})
        zone_args = [f"--zone={p['zone']}"] if p.get("zone") else []
        perm_args = ["--permanent"] if p.get("permanent") else []
        if act == "list_all_zones":
            return {"zones": _run_fw(["--list-all-zones"])}
        if act == "get_active_zones":
            return {"active_zones": _run_fw(["--get-active-zones"])}
        if act == "get_default_zone":
            return {"default_zone": _run_fw(["--get-default-zone"])}
        if act == "set_default_zone":
            if not p.get("confirm"):
                raise ValueError("set_default_zone requires params.confirm=true")
            return {"output": _run_fw([f"--set-default-zone={p['zone']}"])}
        if act == "list_ports":
            return {"ports": _run_fw([*zone_args, "--list-ports"]).split()}
        if act == "list_services":
            return {"services": _run_fw([*zone_args, "--list-services"]).split()}
        if act == "list_rich_rules":
            return {"rich_rules": _run_fw([*zone_args, "--list-rich-rules"]).splitlines()}
        if act == "query_masquerade":
            return {"masquerade": _run_fw([*zone_args, "--query-masquerade"])}
        if act in ("add_port", "remove_port"):
            if not p.get("confirm"):
                raise ValueError(f"{act} requires params.confirm=true")
            flag = "--add-port" if act == "add_port" else "--remove-port"
            return {"output": _run_fw([*zone_args, *perm_args, f"{flag}={p['port']}"])}
        if act in ("add_service", "remove_service"):
            if not p.get("confirm"):
                raise ValueError(f"{act} requires params.confirm=true")
            flag = "--add-service" if act == "add_service" else "--remove-service"
            return {"output": _run_fw([*zone_args, *perm_args, f"{flag}={p['service']}"])}
        if act in ("add_rich_rule", "remove_rich_rule"):
            if not p.get("confirm"):
                raise ValueError(f"{act} requires params.confirm=true")
            flag = "--add-rich-rule" if act == "add_rich_rule" else "--remove-rich-rule"
            return {"output": _run_fw([*zone_args, *perm_args, f"{flag}={p['rule']}"])}
        if act == "add_forward_port":
            if not p.get("confirm"):
                raise ValueError("add_forward_port requires params.confirm=true")
            return {"output": _run_fw([*zone_args, *perm_args, f"--add-forward-port={p['spec']}"])}
        if act == "reload":
            return {"output": _run_fw(["--reload"])}
        raise ValueError(f"Unknown action: {act}")
    raise ValueError(f"Unknown tool: {name}")


def handle_rpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method")
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}, "prompts": {}, "resources": {}}, "serverInfo": {"name": "firewalld-mcp", "version": "0.3.0"}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": [{"name": "audit_firewall", "description": "Inspect active firewalld zones, services, and open ports", "arguments": []}]}}
    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": [{"uri": "firewalld://capabilities", "name": "firewalld MCP Capabilities", "mimeType": "application/json"}]}}
    if method == "resources/read":
        uri = str((req.get("params") or {}).get("uri") or "")
        if uri == "firewalld://capabilities":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"contents": [{"uri": uri, "mimeType": "application/json", "text": json.dumps({"tools": [t["name"] for t in TOOLS]})}]}}
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unknown resource: {uri}"}}
    if method == "tools/call":
        params = req.get("params", {})
        try:
            res = _dispatch_tool(params.get("name", ""), params.get("arguments", {}))
            return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}}
        except Exception as exc:
            logger.exception("Tool failed")
            return {"jsonrpc": "2.0", "id": req_id, "result": {"isError": True, "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}]}}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> None:
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--http", action="store_true", help="Run Streamable HTTP transport instead of stdio")
    parser.add_argument("--host", default=os.environ.get("MCP_HTTP_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("MCP_HTTP_PORT", "8000")))
    args, _ = parser.parse_known_args()
    if args.http or os.environ.get("MCP_TRANSPORT", "").strip().lower() == "http":
        serve_http(server_name="firewalld-mcp", tools_count=len(TOOLS), rpc_handler=handle_rpc_request, host=args.host, port=args.port)
        return
    logging.basicConfig(stream=sys.stderr, level=getattr(logging, os.environ.get("LOG_LEVEL", "WARNING").upper(), logging.WARNING))
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
