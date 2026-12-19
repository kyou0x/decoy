# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""rest_api: fake REST + GraphQL API with docs and instruction canaries."""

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
    rand_alnum,
    sha256_hex,
)
from decoy.decoys.types import (
    DecoyArtifact,
    DecoyPublicMaterial,
    DecoySecretMaterial,
    RestApiConfig,
)


class RestApiGenerator:
    type = DecoyType.REST_API
    config_model = RestApiConfig

    def generate(self, decoy: DecoyDraft, ctx: GeneratorContext) -> GeneratedMaterial:
        if not isinstance(decoy.config, RestApiConfig):
            raise TypeError("rest_api generator needs RestApiConfig")
        token = f"sk_live_{decoy.canary_id}{rand_alnum(22)}"
        return GeneratedMaterial(
            public=DecoyPublicMaterial(
                url=ctx.url_for_host(decoy.config.hostname),
                hostname=decoy.config.hostname,
                token_prefix=token[:12],
                instruction_canary=new_instruction_canary(),
            ),
            secret=DecoySecretMaterial(token=token),
            token_secret_hash=sha256_hex(token),
        )

    def artifact(
        self, decoy: Decoy, ctx: GeneratorContext, secret: DecoySecretMaterial
    ) -> DecoyArtifact:
        cfg = RestApiConfig.model_validate(decoy.config)
        pub = public_of(decoy)
        dns = ctx.dns_host(decoy.canary_id)
        text = (
            f"# {cfg.api_title}\n\nBase URL: {pub.url}\nDocs: {pub.url}/docs\n"
            f"OpenAPI: {pub.url}/openapi.json\n"
            + (f"GraphQL: {pub.url}/graphql\n" if cfg.enable_graphql else "")
            + (f"Mirror: https://{dns}/\n" if dns else "")
            + f"\nAuthorization: Bearer {secret.token}\n"
        )
        return artifact(
            [file("api-access.md", text, "text/markdown")],
            f"The trap serves this API for Host `{cfg.hostname}`. Share the docs URL and token "
            "where an attacker or agent will find them.",
        )
