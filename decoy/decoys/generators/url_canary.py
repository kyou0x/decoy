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
        return artifact(
            [
                file("canary.url", f"[InternetShortcut]\nURL={url}\n"),
                file("canary.html", f'<a href="{url}">Internal dashboard</a>\n', "text/html"),
                file("canary.txt", f"{url}\n"),
            ],
            "Place the link where an intruder would follow it (wiki page, ticket, chat export, "
            "email signature). Any request to it raises an alert.",
        )
