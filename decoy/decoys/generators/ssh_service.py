# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""ssh_service: low-interaction SSH honeypot with a fake shell."""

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
    SshServiceConfig,
)


class SshServiceGenerator:
    type = DecoyType.SSH_SERVICE
    config_model = SshServiceConfig

    def generate(self, decoy: DecoyDraft, ctx: GeneratorContext) -> GeneratedMaterial:
        if not isinstance(decoy.config, SshServiceConfig):
            raise TypeError("ssh_service generator needs SshServiceConfig")
        password = rand_password(14)
        return GeneratedMaterial(
            public=DecoyPublicMaterial(
                hostname=decoy.config.hostname,
                ssh_host=ctx.ssh_host,
                ssh_port=ctx.ssh_port,
                username=decoy.config.username,
            ),
            secret=DecoySecretMaterial(password=password),
            token_secret_hash=sha256_hex(password),
        )

    def artifact(
        self, decoy: Decoy, ctx: GeneratorContext, secret: DecoySecretMaterial
    ) -> DecoyArtifact:
        pub = public_of(decoy)
        cfg = SshServiceConfig.model_validate(decoy.config)
        cmd = f"ssh -p {pub.ssh_port} {pub.username}@{pub.ssh_host}"
        text = (
            f"# {cfg.hostname} (bastion)\nHost {cfg.hostname}\n  HostName {pub.ssh_host}\n"
            f"  Port {pub.ssh_port}\n  User {pub.username}\n\n"
            f"# password: {secret.password}\n# {cmd}\n"
        )
        if dns := ctx.dns_host(decoy.canary_id):
            text += (
                f"\n# DR bastion (same credentials)\nHost {cfg.hostname}-dr\n  HostName {dns}\n"
                f"  Port {pub.ssh_port}\n  User {pub.username}\n"
            )
        return artifact(
            [file("ssh-notes.txt", text)],
            "Leave the snippet in a wiki, shell history or `~/.ssh/config` comment. "
            "Any login attempt and every shell command is captured.",
        )
