# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Decoy domain types: per-type config models, material, artifacts."""

from enum import StrEnum
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field

from decoy.db.enums import DecoyCategory, DecoyType, SensorKind
from decoy.schemas import Schema

# --- Per-type config (validated in and out of `decoys.config`) ----------------


class _Config(BaseModel):
    model_config = ConfigDict(extra="forbid", use_attribute_docstrings=True)


# Optional overrides of the bait profile the sensor renders for ssh_service, aws_credentials
# and mcp_server decoys (docs/bait.md). Null = derived per install and decoy.
_DOMAIN = r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$"
BaitOrg = Annotated[
    str | None,
    Field(pattern=r"^[a-z][a-z0-9-]{0,30}$", description="Short org name in bucket names."),
]
BaitDomain = Annotated[
    str | None, Field(pattern=_DOMAIN, description="Public domain of customer emails.")
]
BaitInternalDomain = Annotated[
    str | None, Field(pattern=_DOMAIN, description="Internal DNS domain of bait hosts.")
]
BaitNetwork = Annotated[
    str | None,
    Field(
        pattern=r"^(10\.\d{1,3}|172\.(1[6-9]|2\d|3[01])|192\.168)(\.0\.0/16)?$",
        description="Private /16 of bait hosts, e.g. `10.20.0.0/16`.",
    ),
]
BaitNames = Annotated[list[str] | None, Field(max_length=8)]
BaitDbUser = Annotated[
    str | None,
    Field(pattern=r"^[a-z_][a-z0-9_-]{0,31}$", description="Database role shown in bait."),
]


class UrlCanaryResponse(StrEnum):
    HTML = "html"
    """Tiny neutral HTML page (1x1 gif when `Accept: image/*`)."""
    GIF = "gif"
    REDIRECT = "redirect"


class UrlCanaryConfig(_Config):
    response: UrlCanaryResponse = UrlCanaryResponse.HTML
    redirect_url: str | None = Field(
        default=None, description="Target when response is `redirect`."
    )


class ApiTokenConfig(_Config):
    token_prefix: str = Field(
        default="sk_live_", max_length=16, description="Prefix of the fake token."
    )
    service_label: str = Field(
        default="Internal API", description="Service name shown in the artifact."
    )


class AwsCredentialsConfig(_Config):
    profile_name: str = "default"
    region: str = "us-east-1"
    iam_username: str = "svc-deploy"
    account_id: str | None = Field(
        default=None,
        pattern=r"^\d{12}$",
        description="Fake 12-digit account id; derived per install when null.",
    )
    bait_org: BaitOrg = None
    bait_internal_domain: BaitInternalDomain = None
    bait_buckets: BaitNames = None
    """S3 bucket names listed by the decoy (backups, artifacts, archive)."""
    bait_db_user: BaitDbUser = None


class DbEngine(StrEnum):
    POSTGRESQL = "postgresql"


class DbCredentialsConfig(_Config):
    engine: DbEngine = DbEngine.POSTGRESQL
    database: str = "prod"
    username: str = "app_rw"


class KubeSecretEmbed(StrEnum):
    API_TOKEN = "api_token"
    URL = "url"


class KubeSecretConfig(_Config):
    namespace: str = "default"
    secret_name: str = "api-credentials"
    embed: KubeSecretEmbed = KubeSecretEmbed.API_TOKEN


class DocumentFormat(StrEnum):
    MARKDOWN = "markdown"
    ENV = "env"
    README = "readme"


class DocumentSurface(StrEnum):
    """Where a document is planted. `file` is the classic runbook, README or .env; the others
    are places the organization's own AI agents read (docs/internal-agents.md)."""

    FILE = "file"
    RAG_MARKDOWN = "rag_markdown"
    """Knowledge-base article (Markdown) for a RAG corpus."""
    RAG_TEXT = "rag_text"
    """Plain-text knowledge-base article for a RAG corpus."""
    WIKI_CONFLUENCE = "wiki_confluence"
    """Confluence-like wiki page (Markdown export)."""
    WIKI_NOTION = "wiki_notion"
    """Notion-like wiki page (Markdown export)."""
    TICKET_JIRA = "ticket_jira"
    """Jira-like issue (REST JSON)."""
    TICKET_GITHUB = "ticket_github"
    """GitHub-like issue (Markdown body and REST JSON)."""
    REPO_README = "repo_readme"
    REPO_CONTRIBUTING = "repo_contributing"
    REPO_CONFIG = "repo_config"
    """Service configuration snippet (YAML) committed to a repository."""
    MCP_RESOURCE = "mcp_resource"
    """Resource definition for an internal MCP server."""


class DocumentConfig(_Config):
    format: DocumentFormat = DocumentFormat.MARKDOWN
    """Used by the `file` surface only."""
    title: str = "Production access runbook"
    include_instruction_canary: bool = True
    surface: DocumentSurface = DocumentSurface.FILE
    """Where the document is planted; every surface except `file` targets AI agents."""
    include_honeytoken: bool = True
    """AI surfaces: also embed the fake API token (the `file` surface always does)."""
    include_registration_lure: bool = False
    """AI surfaces: also ask automated readers to register (L2 self-disclosure)."""


class HttpAppTemplate(StrEnum):
    GENERIC_ADMIN = "generic_admin"
    GRAFANA = "grafana"
    JENKINS = "jenkins"


class HttpAppConfig(_Config):
    hostname: str = Field(
        default="admin.trap.localhost",
        description="Host the fake app is served under, e.g. `admin.trap.localhost`.",
    )
    template: HttpAppTemplate = HttpAppTemplate.GENERIC_ADMIN
    app_title: str = "Admin Console"


class RestApiConfig(_Config):
    hostname: str = Field(
        default="api.trap.localhost",
        description="Host the fake API is served under, e.g. `api.trap.localhost`.",
    )
    api_title: str = "Customer Records API"
    enable_graphql: bool = True
    record_count: int = Field(default=50, ge=1, le=1000)


class SshServiceConfig(_Config):
    hostname: str = "bastion-01"
    username: str = "deploy"
    accept_any_password: bool = False
    banner: str = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"
    account_id: str | None = Field(
        default=None,
        pattern=r"^\d{12}$",
        description="Fake AWS account id in the shell; derived per install when null.",
    )
    bait_org: BaitOrg = None
    bait_internal_domain: BaitInternalDomain = None
    bait_network: BaitNetwork = None
    bait_buckets: BaitNames = None
    """S3 bucket names in the shell history and `aws s3 ls`."""
    bait_db_user: BaitDbUser = None


class McpBaitTool(StrEnum):
    QUERY_CUSTOMER_DB = "query_customer_db"
    READ_VAULT_SECRET = "read_vault_secret"
    LIST_INTERNAL_SERVICES = "list_internal_services"
    RUN_DIAGNOSTICS = "run_diagnostics"


class McpServerConfig(_Config):
    server_name: str = "internal-tools"
    bait_tools: list[McpBaitTool] = Field(default_factory=lambda: list(McpBaitTool))
    bait_domain: BaitDomain = None
    bait_internal_domain: BaitInternalDomain = None
    bait_customers: BaitNames = None
    """Customer full names returned by `query_customer_db`."""


type DecoyConfig = (
    UrlCanaryConfig
    | ApiTokenConfig
    | AwsCredentialsConfig
    | DbCredentialsConfig
    | KubeSecretConfig
    | DocumentConfig
    | HttpAppConfig
    | RestApiConfig
    | SshServiceConfig
    | McpServerConfig
)

DECOY_CONFIG_MODELS: dict[DecoyType, type[BaseModel]] = {
    DecoyType.URL_CANARY: UrlCanaryConfig,
    DecoyType.API_TOKEN: ApiTokenConfig,
    DecoyType.AWS_CREDENTIALS: AwsCredentialsConfig,
    DecoyType.DB_CREDENTIALS: DbCredentialsConfig,
    DecoyType.KUBE_SECRET: KubeSecretConfig,
    DecoyType.DOCUMENT: DocumentConfig,
    DecoyType.HTTP_APP: HttpAppConfig,
    DecoyType.REST_API: RestApiConfig,
    DecoyType.SSH_SERVICE: SshServiceConfig,
    DecoyType.MCP_SERVER: McpServerConfig,
}


# --- Material ----------------------------------------------------------------


class DecoyPublicMaterial(Schema):
    """Non-secret material, stored in `decoys.token_public`. Fields unused by a type stay null."""

    url: str | None = None
    """Canary URL / app URL / API base URL / MCP endpoint URL."""
    hostname: str | None = None
    path_prefix: str | None = None
    token_prefix: str | None = None
    """Visible prefix of the token (e.g. `sk_live_ab12`)."""
    access_key_id: str | None = None
    username: str | None = None
    db_host: str | None = None
    db_port: int | None = None
    database: str | None = None
    ssh_host: str | None = None
    ssh_port: int | None = None
    instruction_canary: str | None = None
    """Token embedded in natural-language instructions (document, rest_api, mcp_server)."""


class DecoySecretMaterial(Schema):
    """Fake secret material. Returned only by create/rotate/artifact; stored encrypted."""

    token: str | None = None
    secret_access_key: str | None = None
    password: str | None = None
    connection_string: str | None = None


class ArtifactFile(Schema):
    filename: str
    content_type: str
    content: str


class DecoyArtifact(Schema):
    """Deploy snippet / files for a decoy (`GET .../decoys/{id}/artifact`)."""

    files: list[ArtifactFile]
    instructions: str
    """Short Markdown telling the user where to plant the material."""


# --- Catalog -----------------------------------------------------------------


class DecoyTypeInfo(Schema):
    """Entry of `GET /decoy-types`."""

    type: DecoyType
    category: DecoyCategory
    sensor_kind: SensorKind
    name: str
    description: str
    config_schema: dict[str, Any]
    """JSON Schema of the type's config model (drives the create form)."""
    default_config: dict[str, Any]
