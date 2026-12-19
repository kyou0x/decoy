# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""aws_credentials: fake AKIA key pair plus config pointing at the trap's STS/S3."""

import secrets

from decoy.db.enums import DecoyType
from decoy.db.models import Decoy
from decoy.decoys.generators.base import (
    DecoyDraft,
    GeneratedMaterial,
    GeneratorContext,
    artifact,
    file,
    public_of,
    sha256_hex,
)
from decoy.decoys.types import (
    AwsCredentialsConfig,
    DecoyArtifact,
    DecoyPublicMaterial,
    DecoySecretMaterial,
)

_B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


class AwsCredentialsGenerator:
    type = DecoyType.AWS_CREDENTIALS
    config_model = AwsCredentialsConfig

    def generate(self, decoy: DecoyDraft, ctx: GeneratorContext) -> GeneratedMaterial:
        # AKIA + canary (10, uppercased base32) + 6 random base32 chars = 20 chars.
        tail = "".join(secrets.choice(_B32) for _ in range(6))
        key_id = f"AKIA{decoy.canary_id.upper()}{tail}"
        secret_key = "".join(secrets.choice(_B64) for _ in range(40))
        return GeneratedMaterial(
            public=DecoyPublicMaterial(
                url=ctx.trap_url, hostname=ctx.trap_host, access_key_id=key_id
            ),
            secret=DecoySecretMaterial(secret_access_key=secret_key),
            token_secret_hash=sha256_hex(secret_key),
        )

    def artifact(
        self, decoy: Decoy, ctx: GeneratorContext, secret: DecoySecretMaterial
    ) -> DecoyArtifact:
        cfg = AwsCredentialsConfig.model_validate(decoy.config)
        pub = public_of(decoy)
        profile = cfg.profile_name
        header = "[default]" if profile == "default" else f"[{profile}]"
        cfg_header = "[default]" if profile == "default" else f"[profile {profile}]"
        creds = (
            f"{header}\naws_access_key_id = {pub.access_key_id}\n"
            f"aws_secret_access_key = {secret.secret_access_key}\n"
        )
        conf = (
            f"{cfg_header}\nregion = {cfg.region}\noutput = json\nendpoint_url = {ctx.trap_url}\n"
        )
        if dns := ctx.dns_host(decoy.canary_id):
            # Disaster-recovery profile whose endpoint is the DNS canary.
            dr = "dr" if profile == "default" else f"{profile}-dr"
            creds += (
                f"\n[{dr}]\naws_access_key_id = {pub.access_key_id}\n"
                f"aws_secret_access_key = {secret.secret_access_key}\n"
            )
            conf += (
                f"\n[profile {dr}]\nregion = {cfg.region}\noutput = json\n"
                f"endpoint_url = https://{dns}\n"
            )
        return artifact(
            [file("credentials", creds), file("config", conf)],
            "Save as `~/.aws/credentials` and `~/.aws/config` on a host an attacker may "
            "compromise. The keys are inert; any AWS API call goes to the trap.",
        )
