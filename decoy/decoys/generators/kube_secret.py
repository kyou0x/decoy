# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""kube_secret: Kubernetes Secret YAML embedding an api token or canary URL."""

import base64

from decoy.db.enums import DecoyType
from decoy.db.models import Decoy
from decoy.decoys.generators.base import (
    DecoyDraft,
    GeneratedMaterial,
    GeneratorContext,
    artifact,
    canary_url,
    file,
    public_of,
    rand_alnum,
    sha256_hex,
)
from decoy.decoys.types import (
    DecoyArtifact,
    DecoyPublicMaterial,
    DecoySecretMaterial,
    KubeSecretConfig,
    KubeSecretEmbed,
)


def _b64(value: str) -> str:
    return base64.b64encode(value.encode()).decode()


class KubeSecretGenerator:
    type = DecoyType.KUBE_SECRET
    config_model = KubeSecretConfig

    def generate(self, decoy: DecoyDraft, ctx: GeneratorContext) -> GeneratedMaterial:
        if not isinstance(decoy.config, KubeSecretConfig):
            raise TypeError("kube_secret generator needs KubeSecretConfig")
        if decoy.config.embed is KubeSecretEmbed.URL:
            return GeneratedMaterial(
                public=DecoyPublicMaterial(
                    url=canary_url(ctx, decoy.canary_id),
                    hostname=ctx.trap_host,
                    path_prefix=f"/c/{decoy.canary_id}",
                ),
                secret=DecoySecretMaterial(),
            )
        token = f"sk_live_{decoy.canary_id}{rand_alnum(22)}"
        return GeneratedMaterial(
            public=DecoyPublicMaterial(
                url=f"{ctx.trap_url}/api/v1", hostname=ctx.trap_host, token_prefix=token[:12]
            ),
            secret=DecoySecretMaterial(token=token),
            token_secret_hash=sha256_hex(token),
        )

    def artifact(
        self, decoy: Decoy, ctx: GeneratorContext, secret: DecoySecretMaterial
    ) -> DecoyArtifact:
        cfg = KubeSecretConfig.model_validate(decoy.config)
        pub = public_of(decoy)
        if cfg.embed is KubeSecretEmbed.URL:
            data = f"  callback-url: {_b64(pub.url or '')}\n"
        else:
            data = f"  api-url: {_b64(pub.url or '')}\n  api-token: {_b64(secret.token or '')}\n"
        if dns := ctx.dns_host(decoy.canary_id):
            data += f"  failover-url: {_b64(f'https://{dns}/')}\n"
        yaml = (
            "apiVersion: v1\nkind: Secret\nmetadata:\n"
            f"  name: {cfg.secret_name}\n  namespace: {cfg.namespace}\ntype: Opaque\ndata:\n{data}"
        )
        return artifact(
            [file(f"{cfg.secret_name}.yaml", yaml, "application/yaml")],
            f"Apply to namespace `{cfg.namespace}` or leave it in a manifests repo "
            "(`kubectl apply -f`). The embedded credential is inert and alerts when used.",
        )
