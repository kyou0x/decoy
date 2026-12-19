# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""api_token: fake bearer token for a fake REST API hosted by the trap."""

from decoy.db.enums import DecoyType
from decoy.db.models import Decoy
from decoy.decoys.generators.base import (
    DecoyDraft,
    GeneratedMaterial,
    GeneratorContext,
    artifact,
    file,
    public_of,
    rand_alnum,
    sha256_hex,
)
from decoy.decoys.types import (
    ApiTokenConfig,
    DecoyArtifact,
    DecoyPublicMaterial,
    DecoySecretMaterial,
)


class ApiTokenGenerator:
    type = DecoyType.API_TOKEN
    config_model = ApiTokenConfig

    def generate(self, decoy: DecoyDraft, ctx: GeneratorContext) -> GeneratedMaterial:
        if not isinstance(decoy.config, ApiTokenConfig):
            raise TypeError("api_token generator needs ApiTokenConfig")
        token = f"{decoy.config.token_prefix}{decoy.canary_id}{rand_alnum(22)}"
        return GeneratedMaterial(
            public=DecoyPublicMaterial(
                url=f"{ctx.trap_url}/api/v1",
                hostname=ctx.trap_host,
                token_prefix=token[: len(decoy.config.token_prefix) + 4],
            ),
            secret=DecoySecretMaterial(token=token),
            token_secret_hash=sha256_hex(token),
        )

    def artifact(
        self, decoy: Decoy, ctx: GeneratorContext, secret: DecoySecretMaterial
    ) -> DecoyArtifact:
        label = decoy.config.get("service_label", "Internal API")
        base = public_of(decoy).url
        env = f"# {label}\nAPI_BASE_URL={base}\nAPI_TOKEN={secret.token}\n"
        if dns := ctx.dns_host(decoy.canary_id):
            env += f"API_FAILOVER_URL=https://{dns}/api/v1\n"
        curl = f'curl -H "Authorization: Bearer {secret.token}" {base}/whoami\n'
        return artifact(
            [file(".env", env), file("usage.sh", curl, "text/x-shellscript")],
            "Add the variables to an env file or secret store an attacker could reach. "
            "Using the token against the trap raises an alert.",
        )
