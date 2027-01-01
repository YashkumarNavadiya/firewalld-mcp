import json
from unittest.mock import MagicMock, patch
from firewalld_mcp.server import TOOLS, handle_rpc_request


def test_firewalld_mocked():
    assert len(TOOLS) == 2
    with patch("firewalld_mcp.server.shutil.which", return_value="/usr/bin/firewall-cmd"), patch(
        "firewalld_mcp.server.subprocess.run", return_value=MagicMock(returncode=0, stdout="8080/tcp 443/tcp\n", stderr="")
    ):
        res = handle_rpc_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "firewalld_ops", "arguments": {"action": "list_ports"}}})
        assert "8080/tcp" in json.loads(res["result"]["content"][0]["text"])["ports"]


def test_dry_run_preview():
    res = handle_rpc_request({"jsonrpc": "2.0", "id": 88, "method": "tools/call", "params": {"name": "firewalld_ops", "arguments": {"action": "add_port", "params": {"port": "8080/tcp", "confirm": True, "dry_run": True}}}})
    assert "dry_run" in res["result"]["content"][0]["text"]
