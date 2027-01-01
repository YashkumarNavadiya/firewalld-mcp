# firewalld-mcp

[![Firewalld MCP server](https://mcprush.com/badge/firewalld-mcp/card.svg)](https://mcprush.com/to/firewalld-mcp?ref=badge)

[![PyPI](https://img.shields.io/pypi/v/firewalld-mcp.svg)](https://pypi.org/project/firewalld-mcp/) [![CI](https://github.com/YashkumarNavadiya/firewalld-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/YashkumarNavadiya/firewalld-mcp/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![MCP Registry](https://img.shields.io/badge/MCP_Registry-Published-38bdf8.svg)](https://registry.modelcontextprotocol.io/)

Token-efficient, zero-dependency Model Context Protocol (MCP) server for firewalld (zones, ports, services, rich rules)

## Highlights

- **Zero runtime dependencies** — pure Python standard library (`urllib`, `json`, `subprocess`, `ssl`), minimal supply-chain footprint.
- **Token-efficient output** — compact structured JSON responses designed to conserve LLM context.
- **Dual transport** — `stdio` (default for desktop clients) and `--http` (Streamable HTTP on `127.0.0.1:8000/mcp`).

## Quickstart & Client Configuration

### Claude Desktop / Cursor / VS Code (`uvx`)

```json
{
  "mcpServers": {
    "firewalld": {
      "command": "uvx",
      "args": [
        "firewalld-mcp"
      ]
    }
  }
}
```

### CLI Usage (`pip` / `pipx`)

```bash
pip install firewalld-mcp
firewalld-mcp           # stdio (default)
firewalld-mcp --http    # Streamable HTTP on 127.0.0.1:8000/mcp
```

## Tools (2)

| Tool | Description | Parameters |
|---|---|---|
| `firewalld_status` | Check firewall-cmd availability and daemon state | — |
| `firewalld_ops` | Manage firewalld: list_all_zones, get_active_zones, get_default_zone, set_default_zone, list_ports, list_services, list_rich_rules, add_port, remove_port, add_service, remove_service, add_rich_rule, remove_rich_rule, add_forward_port, query_masquerade, reload | `action`*, `params` |

*Parameters marked with `*` are required.*

## Security & License

- Scanned with `bandit` and tested with `pytest` on every commit via GitHub Actions CI.
- Dependabot vulnerability alerts and automated security updates enabled.
- **License:** MIT — see [LICENSE](LICENSE).

<!-- mcp-name: io.github.YashkumarNavadiya/firewalld-mcp -->
