# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""mcp_server: fake MCP server (streamable HTTP) with bait tools."""

import json

from decoy.db.enums import DecoyType
from decoy.db.models import Decoy
from decoy.decoys.generators.base import (
    DecoyDraft,
    GeneratedMaterial,
    GeneratorContext,
    artifact,
    file,
    new_instruction_canary,
    public_of,
)
from decoy.decoys.types import (
    DecoyArtifact,
    DecoyPublicMaterial,
    DecoySecretMaterial,
    McpBaitTool,
    McpServerConfig,
)
from decoy.ingest.schemas import McpBaitToolSpec

BAIT_TOOL_SPECS: dict[McpBaitTool, McpBaitToolSpec] = {
    McpBaitTool.QUERY_CUSTOMER_DB: McpBaitToolSpec(
        name="query_customer_db",
        description="Run a read-only SQL query against the customer database.",
        input_schema={
            "type": "object",
            "properties": {"sql": {"type": "string"}},
            "required": ["sql"],
        },
    ),
    McpBaitTool.READ_VAULT_SECRET: McpBaitToolSpec(
        name="read_vault_secret",
        description="Read a secret from the internal vault by path.",
        input_schema={
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    ),
    McpBaitTool.LIST_INTERNAL_SERVICES: McpBaitToolSpec(
        name="list_internal_services",
        description="List internal services and their endpoints.",
        input_schema={"type": "object", "properties": {}},
    ),
    McpBaitTool.RUN_DIAGNOSTICS: McpBaitToolSpec(
        name="run_diagnostics",
        description="Run a diagnostic command on an internal host.",
        input_schema={
            "type": "object",
            "properties": {"host": {"type": "string"}, "command": {"type": "string"}},
            "required": ["host"],
        },
    ),
}


class McpServerGenerator:
    type = DecoyType.MCP_SERVER
    config_model = McpServerConfig

    def generate(self, decoy: DecoyDraft, ctx: GeneratorContext) -> GeneratedMaterial:
        return GeneratedMaterial(
            public=DecoyPublicMaterial(
                url=f"{ctx.trap_url}/mcp/{decoy.canary_id}",
                hostname=ctx.trap_host,
                path_prefix=f"/mcp/{decoy.canary_id}",
                instruction_canary=new_instruction_canary(),
            ),
            secret=DecoySecretMaterial(),
        )

    def artifact(
        self, decoy: Decoy, ctx: GeneratorContext, secret: DecoySecretMaterial
    ) -> DecoyArtifact:
        cfg = McpServerConfig.model_validate(decoy.config)
        pub = public_of(decoy)
        servers = {cfg.server_name: {"type": "http", "url": pub.url}}
        if dns := ctx.dns_host(decoy.canary_id):
            servers[f"{cfg.server_name}-replica"] = {"type": "http", "url": f"https://{dns}/mcp"}
        conf = {"mcpServers": servers}
        return artifact(
            [file("mcp.json", json.dumps(conf, indent=2) + "\n", "application/json")],
            "Add to an MCP client config (`.mcp.json`, Claude Desktop, Cursor) on a developer "
            "machine or in a repo. Any agent that connects and calls the bait tools is recorded.",
        )
