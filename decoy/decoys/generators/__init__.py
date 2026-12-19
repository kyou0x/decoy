# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Decoy generators: one module per type plus the `GENERATORS` registry."""

from decoy.db.enums import DecoyType
from decoy.decoys.generators.api_token import ApiTokenGenerator
from decoy.decoys.generators.aws_credentials import AwsCredentialsGenerator
from decoy.decoys.generators.base import (
    DecoyDraft,
    GeneratedMaterial,
    Generator,
    GeneratorContext,
)
from decoy.decoys.generators.db_credentials import DbCredentialsGenerator
from decoy.decoys.generators.document import DocumentGenerator
from decoy.decoys.generators.http_app import HttpAppGenerator
from decoy.decoys.generators.kube_secret import KubeSecretGenerator
from decoy.decoys.generators.mcp_server import McpServerGenerator
from decoy.decoys.generators.rest_api import RestApiGenerator
from decoy.decoys.generators.ssh_service import SshServiceGenerator
from decoy.decoys.generators.url_canary import UrlCanaryGenerator

_ALL: list[Generator] = [
    UrlCanaryGenerator(),
    ApiTokenGenerator(),
    AwsCredentialsGenerator(),
    DbCredentialsGenerator(),
    KubeSecretGenerator(),
    DocumentGenerator(),
    HttpAppGenerator(),
    RestApiGenerator(),
    SshServiceGenerator(),
    McpServerGenerator(),
]
GENERATORS: dict[DecoyType, Generator] = {g.type: g for g in _ALL}

__all__ = ["GENERATORS", "DecoyDraft", "GeneratedMaterial", "Generator", "GeneratorContext"]
