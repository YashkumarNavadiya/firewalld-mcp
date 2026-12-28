from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import sys
from typing import Any

logger = logging.getLogger("firewalld_mcp")


def _tool(name: str, description: str, properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "object", "properties": properties}
    if required:
        schema["required"] = required
    return {"name": name, "description": description, "inputSchema": schema}


TOOLS: list[dict[str, Any]] = [
    _tool("firewalld_status", "Check firewall-cmd availability and daemon state", {}),
    _tool(
        "firewalld_ops",
        "Manage firewalld: list_all_zones, get_active_zones, list_ports, list_services, add_port, remove_port, reload",
        {
            "action": {"type": "string", "enum": ["list_all_zones", "get_active_zones", "list_ports", "list_services", "add_port", "remove_port", "reload"]},
            "params": {"type": "object", "default": {}},
        },
        ["action"],
    ),
]


def _fw_bin() -> str:
    found = shutil.which("firewall-cmd")
    if not found:
        raise RuntimeError("'firewall-cmd' not found in PATH")
    return found


def _run_fw(args: list[str]) -> str:
    proc = subprocess.run([_fw_bin(), *args], capture_output=True, text=True, timeout=20, check=False)  # nosec B603 - validated list without shell=True
    if proc.returncode != 0:
        raise RuntimeError(f"firewall-cmd {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def _dispatch_tool(name: str, args: dict[str, Any]) -> Any:
    if name == "firewalld_status":
        fw = shutil.which("firewall-cmd")
        state = _run_fw(["--state"]) if fw else None
        return {"firewall_cmd": fw, "state": state}
    if name == "firewalld_ops":
        act = args["action"]
        p = args.get("params", {})
        zone_args = [f"--zone={p['zone']}"] if p.get("zone") else []
        if act == "list_all_zones":
            return {"zones": _run_fw(["--list-all-zones"])}
        if act == "get_active_zones":
            return {"active_zones": _run_fw(["--get-active-zones"])}
        if act == "list_ports":
            return {"ports": _run_fw([*zone_args, "--list-ports"]).split()}
        if act == "list_services":
            return {"services": _run_fw([*zone_args, "--list-services"]).split()}
        if act in ("add_port", "remove_port"):
            if not p.get("confirm"):
                raise ValueError(f"{act} requires params.confirm=true")
            port_proto = str(p["port"])  # e.g. "8080/tcp"
            flag = "--add-port" if act == "add_port" else "--remove-port"
            cmd = [*zone_args, f"{flag}={port_proto}"]
            if p.get("permanent"):
                cmd.append("--permanent")
            return {"output": _run_fw(cmd), "port": port_proto}
        if act == "reload":
            return {"output": _run_fw(["--reload"])}
        raise ValueError(f"Unknown action: {act}")
    raise ValueError(f"Unknown tool: {name}")


def handle_rpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method")
    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}, "prompts": {}, "resources": {}}, "serverInfo": {"name": "firewalld-mcp", "version": "0.1.0"}}}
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
