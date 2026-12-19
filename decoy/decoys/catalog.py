# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""`/decoy-types` catalog."""

from decoy.db.enums import DECOY_TYPE_CATEGORY, DECOY_TYPE_SENSOR_KIND, DecoyType
from decoy.decoys.generators import GENERATORS
from decoy.decoys.types import DecoyTypeInfo

_INFO: dict[DecoyType, tuple[str, str]] = {
    DecoyType.URL_CANARY: ("URL canary", "Unique URL; any hit raises an alert."),
    DecoyType.API_TOKEN: ("API token", "Fake bearer token for a fake REST API hosted by the trap."),
    DecoyType.AWS_CREDENTIALS: (
        "AWS credentials",
        "Fake access key pair and ~/.aws config pointing at the trap's STS/S3.",
    ),
    DecoyType.DB_CREDENTIALS: (
        "Database credentials",
        "Fake connection string pointing at the trap's database listener.",
    ),
    DecoyType.KUBE_SECRET: (
        "Kubernetes secret",
        "Kubernetes Secret manifest embedding a fake token or canary URL.",
    ),
    DecoyType.DOCUMENT: (
        "Document",
        "Markdown/.env/README with embedded canaries and an instruction canary, or a RAG "
        "article, wiki page, ticket, repository file or MCP resource for your own AI agents.",
    ),
    DecoyType.HTTP_APP: ("HTTP app", "Fake admin/login app served by the trap under a hostname."),
    DecoyType.REST_API: (
        "REST API",
        "Fake REST and GraphQL API with docs, synthetic data and canary records.",
    ),
    DecoyType.SSH_SERVICE: ("SSH service", "Low-interaction SSH honeypot with a fake shell."),
    DecoyType.MCP_SERVER: ("MCP server", "Fake MCP server with bait tools and resources."),
}


def list_types() -> list[DecoyTypeInfo]:
    out: list[DecoyTypeInfo] = []
    for t in DecoyType:
        model = GENERATORS[t].config_model
        name, desc = _INFO[t]
        out.append(
            DecoyTypeInfo(
                type=t,
                category=DECOY_TYPE_CATEGORY[t],
                sensor_kind=DECOY_TYPE_SENSOR_KIND[t],
                name=name,
                description=desc,
                config_schema=model.model_json_schema(),
                default_config=model().model_dump(mode="json"),
            )
        )
    return out
