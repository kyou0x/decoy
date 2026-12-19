// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { DownloadIcon } from "lucide-react";
import type { DecoyArtifact, DecoySecretMaterial } from "@/client/types.gen";
import { CopyButton } from "@/components/common/copy-button";
import {
  SecretCallout,
  ShownOnceWarning,
} from "@/components/common/secret-callout";
import { Button } from "@/components/ui/button";
import { downloadText } from "@/lib/format";

const SECRET_LABELS: [keyof DecoySecretMaterial, string][] = [
  ["token", "Token"],
  ["secret_access_key", "Secret access key"],
  ["password", "Password"],
  ["connection_string", "Connection string"],
];

export function ArtifactView({
  artifact,
  secret,
}: {
  artifact: DecoyArtifact;
  secret?: DecoySecretMaterial;
}) {
  const secrets = SECRET_LABELS.filter(([k]) => secret?.[k]);
  return (
    <div className="space-y-4">
      {secrets.length > 0 ? (
        <>
          <ShownOnceWarning what="secret material" />
          {secrets.map(([k, label]) => (
            <SecretCallout key={k} label={label} value={String(secret?.[k])} />
          ))}
        </>
      ) : null}
      {artifact.instructions ? (
        <p className="text-sm text-muted-foreground">{artifact.instructions}</p>
      ) : null}
      {artifact.files.map((f) => (
        <div key={f.filename} className="rounded-md border">
          <div className="flex items-center justify-between border-b px-3 py-1.5">
            <span className="font-mono text-xs">{f.filename}</span>
            <div className="flex">
              <CopyButton value={f.content} label="Copy file" />
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                aria-label="Download file"
                onClick={() =>
                  downloadText(f.filename, f.content, f.content_type)
                }
              >
                <DownloadIcon />
              </Button>
            </div>
          </div>
          <pre className="max-h-64 overflow-auto p-3 font-mono text-xs">
            {f.content}
          </pre>
        </div>
      ))}
    </div>
  );
}
