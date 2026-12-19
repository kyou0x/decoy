# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""db_credentials: fake connection string pointing at the trap's DB listener."""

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
    DbCredentialsConfig,
    DecoyArtifact,
    DecoyPublicMaterial,
    DecoySecretMaterial,
)


class DbCredentialsGenerator:
    type = DecoyType.DB_CREDENTIALS
    config_model = DbCredentialsConfig

    def generate(self, decoy: DecoyDraft, ctx: GeneratorContext) -> GeneratedMaterial:
        if not isinstance(decoy.config, DbCredentialsConfig):
            raise TypeError("db_credentials generator needs DbCredentialsConfig")
        cfg = decoy.config
        password = rand_password()
        conn = f"postgresql://{cfg.username}:{password}@{ctx.db_host}:{ctx.db_port}/{cfg.database}"
        return GeneratedMaterial(
            public=DecoyPublicMaterial(
                db_host=ctx.db_host,
                db_port=ctx.db_port,
                database=cfg.database,
                username=cfg.username,
            ),
            secret=DecoySecretMaterial(password=password, connection_string=conn),
            token_secret_hash=sha256_hex(password),
        )

    def artifact(
        self, decoy: Decoy, ctx: GeneratorContext, secret: DecoySecretMaterial
    ) -> DecoyArtifact:
        pub = public_of(decoy)
        env = (
            f"DATABASE_URL={secret.connection_string}\n"
            f"PGHOST={pub.db_host}\nPGPORT={pub.db_port}\nPGDATABASE={pub.database}\n"
            f"PGUSER={pub.username}\nPGPASSWORD={secret.password}\n"
        )
        if dns := ctx.dns_host(decoy.canary_id):
            env += (
                f"DATABASE_REPLICA_URL=postgresql://{pub.username}:{secret.password}"
                f"@{dns}:{pub.db_port}/{pub.database}\n"
            )
        return artifact(
            [file(".env.database", env)],
            "Plant in an application config or CI variable. Connection attempts reach the trap.",
        )
