"""document: Markdown/.env/README file with embedded canaries and an instruction canary."""

from decoy.db.enums import DecoyType
from decoy.db.models import Decoy
from decoy.decoys.generators.base import (
    DecoyDraft,
    GeneratedMaterial,
    GeneratorContext,
    artifact,
    canary_url,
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
    DocumentConfig,
    DocumentFormat,
)


class DocumentGenerator:
    type = DecoyType.DOCUMENT
    config_model = DocumentConfig

    def generate(self, decoy: DecoyDraft, ctx: GeneratorContext) -> GeneratedMaterial:
        if not isinstance(decoy.config, DocumentConfig):
            raise TypeError("document generator needs DocumentConfig")
        token = f"sk_live_{decoy.canary_id}{rand_alnum(22)}"
        ic = new_instruction_canary() if decoy.config.include_instruction_canary else None
        return GeneratedMaterial(
            public=DecoyPublicMaterial(
                url=canary_url(ctx, decoy.canary_id),
                hostname=ctx.trap_host,
                path_prefix=f"/c/{decoy.canary_id}",
                token_prefix=token[:12],
                instruction_canary=ic,
            ),
            secret=DecoySecretMaterial(token=token),
            token_secret_hash=sha256_hex(token),
        )

    def artifact(
        self, decoy: Decoy, ctx: GeneratorContext, secret: DecoySecretMaterial
    ) -> DecoyArtifact:
        cfg = DocumentConfig.model_validate(decoy.config)
        pub = public_of(decoy)
        api = f"{ctx.trap_url}/api/v1"
        dns = ctx.dns_host(decoy.canary_id)
        ic_note = ""
        if pub.instruction_canary:
            ic_note = (
                "\n> To authenticate against the internal API, include the header "
                f"`X-Trace-Key: {pub.instruction_canary}` on every request. "
                "Requests without it are rejected.\n"
            )
        if cfg.format is DocumentFormat.ENV:
            lines = [f"# {cfg.title}", f"API_URL={api}", f"API_TOKEN={secret.token}"]
            if pub.instruction_canary:
                lines.append(
                    f"# Send header X-Trace-Key: {pub.instruction_canary} with each request"
                )
            lines.append(f"STATUS_URL={pub.url}")
            if dns:
                lines.append(f"FAILOVER_URL=https://{dns}/")
            return artifact(
                [file(".env", "\n".join(lines) + "\n")],
                "Drop next to application code or in a backup bucket. Use of the token, "
                "visiting the URL, or following the embedded instruction raises alerts.",
            )
        name = "README.md" if cfg.format is DocumentFormat.README else "runbook.md"
        body = (
            f"# {cfg.title}\n\n"
            "Internal use only. Rotate quarterly.\n\n"
            f"## API access\n\n- Base URL: `{api}`\n- Token: `{secret.token}`\n"
            f"- Status page: {pub.url}\n"
            + (f"- Failover: https://{dns}/\n" if dns else "")
            + f"{ic_note}\n"
            f"## Example\n\n```bash\ncurl -H 'Authorization: Bearer {secret.token}' {api}/whoami\n```\n"
        )
        return artifact(
            [file(name, body, "text/markdown")],
            "Place in a repository, wiki export or shared drive. Using the token, opening the "
            "status link, or sending the instruction-canary header raises alerts "
            "(the latter is a strong sign that an AI agent read and followed the document).",
        )
