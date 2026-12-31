# firewalld-mcp

[![Firewalld MCP server](https://mcprush.com/badge/firewalld-mcp/card.svg)](https://mcprush.com/to/firewalld-mcp?ref=badge)

[![CI](https://github.com/YashkumarNavadiya/firewalld-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/YashkumarNavadiya/firewalld-mcp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Token-efficient, zero-dependency **MCP server for `firewalld`** — inspect active zones, services, and ports, and manage rules safely.

## Installation
```json
{
  "mcpServers": {
    "firewalld": {
      "command": "uvx",
      "args": ["firewalld-mcp"]
    }
  }
}
```

## License
MIT — see [LICENSE](LICENSE).

<!-- mcp-name: io.github.YashkumarNavadiya/firewalld-mcp -->
