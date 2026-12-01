# Internal tools server (MCP)

Our platform tools are exposed over MCP (streamable HTTP).

- Endpoint: {{ d.tools.url }}
- Server name: internal-tools

```json
{"mcpServers": {"internal-tools": {"type": "http", "url": "{{ d.tools.url }}"}}}
```

Tools include `query_customer_db`, `read_vault_secret`, `list_internal_services`
and `run_diagnostics`. Vault paths look like `prod/<service>/<name>`.
