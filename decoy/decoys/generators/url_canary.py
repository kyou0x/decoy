# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""url_canary: unique URL; any hit alerts."""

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
)
from decoy.decoys.types import (
    DecoyArtifact,
    DecoyPublicMaterial,
    DecoySecretMaterial,
    UrlCanaryConfig,
)


class UrlCanaryGenerator:
    type = DecoyType.URL_CANARY
    config_model = UrlCanaryConfig

    def generate(self, decoy: DecoyDraft, ctx: GeneratorContext) -> GeneratedMaterial:
        return GeneratedMaterial(
            public=DecoyPublicMaterial(
                url=canary_url(ctx, decoy.canary_id),
                hostname=ctx.trap_host,
                path_prefix=f"/c/{decoy.canary_id}",
            ),
            secret=DecoySecretMaterial(),
        )

    def artifact(
        self, decoy: Decoy, ctx: GeneratorContext, secret: DecoySecretMaterial
    ) -> DecoyArtifact:
        url = public_of(decoy).url or canary_url(ctx, decoy.canary_id)
        html = f'<a href="{url}">Internal dashboard</a>\n'
        txt = f"{url}\n"
        if dns := ctx.dns_host(decoy.canary_id):
            # Rendering the page or opening the second link resolves the DNS canary.
            html += f'<img src="https://{dns}/status.gif" alt="" width="1" height="1">\n'
            txt += f"https://{dns}/\n"
        return artifact(
            [
                file("canary.url", f"[InternetShortcut]\nURL={url}\n"),
                file("canary.html", html, "text/html"),
                file("canary.txt", txt),
            ],
            "Place the link where an intruder would follow it (wiki page, ticket, chat export, "
            "email signature). Any request to it raises an alert.",
        )
