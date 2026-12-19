# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""http_app: fake admin/login app served by the trap under a hostname."""

from decoy.db.enums import DecoyType
from decoy.db.models import Decoy
from decoy.decoys.generators.base import (
    DecoyDraft,
    GeneratedMaterial,
    GeneratorContext,
    artifact,
    file,
    public_of,
    rand_password,
    sha256_hex,
)
from decoy.decoys.types import (
    DecoyArtifact,
    DecoyPublicMaterial,
    DecoySecretMaterial,
    HttpAppConfig,
)


class HttpAppGenerator:
    type = DecoyType.HTTP_APP
    config_model = HttpAppConfig

    def generate(self, decoy: DecoyDraft, ctx: GeneratorContext) -> GeneratedMaterial:
        if not isinstance(decoy.config, HttpAppConfig):
            raise TypeError("http_app generator needs HttpAppConfig")
        password = rand_password(16)
        return GeneratedMaterial(
            public=DecoyPublicMaterial(
                url=ctx.url_for_host(decoy.config.hostname),
                hostname=decoy.config.hostname,
                username="admin",
            ),
            secret=DecoySecretMaterial(password=password),
            token_secret_hash=sha256_hex(password),
        )

    def artifact(
        self, decoy: Decoy, ctx: GeneratorContext, secret: DecoySecretMaterial
    ) -> DecoyArtifact:
        cfg = HttpAppConfig.model_validate(decoy.config)
        pub = public_of(decoy)
        text = (
            f"{cfg.app_title}\nURL: {pub.url}\nUsername: {pub.username}\n"
            f"Password: {secret.password}\n"
        )
        if dns := ctx.dns_host(decoy.canary_id):
            text += f"Backup URL: https://{dns}/\n"
        return artifact(
            [file("admin-console.txt", text)],
            f"The trap serves this app for Host `{cfg.hostname}`. Point DNS (or an /etc/hosts "
            "entry) for that name at the trap and share the credentials in a password note.",
        )
