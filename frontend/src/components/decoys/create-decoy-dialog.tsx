// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { ArrowLeftIcon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import type { DecoyTypeInfo, DecoyWithSecret } from "@/client/types.gen";
import { TableSkeleton } from "@/components/common/table-skeleton";
import { ArtifactView } from "@/components/decoys/artifact-view";
import { DecoyTypeIcon } from "@/components/decoys/decoy-type-icon";
import { type ConfigValue, SchemaForm } from "@/components/decoys/schema-form";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useCreateDecoy, useDecoyTypes } from "@/hooks/use-decoys";
import { apiErrorMessage } from "@/lib/api";

export function CreateDecoyDialog({
  workspaceId,
  open,
  onOpenChange,
}: {
  workspaceId: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const types = useDecoyTypes();
  const create = useCreateDecoy(workspaceId);
  const [picked, setPicked] = useState<DecoyTypeInfo | null>(null);
  const [name, setName] = useState("");
  const [placement, setPlacement] = useState("");
  const [config, setConfig] = useState<ConfigValue>({});
  const [result, setResult] = useState<DecoyWithSecret | null>(null);

  function reset() {
    setPicked(null);
    setName("");
    setPlacement("");
    setConfig({});
    setResult(null);
  }

  function close(next: boolean) {
    onOpenChange(next);
    if (!next) reset();
  }

  function pick(t: DecoyTypeInfo) {
    setPicked(t);
    setConfig({ ...t.default_config });
    setName(t.name);
  }

  function submit() {
    if (!picked) return;
    create.mutate(
      { name, type: picked.type, placement: placement || null, config },
      {
        onSuccess: setResult,
        onError: (e) => toast.error(apiErrorMessage(e)),
      },
    );
  }

  const title = result
    ? "Decoy created"
    : picked
      ? `New ${picked.name.toLowerCase()}`
      : "Create decoy";
  const description = result
    ? "Deploy the artifact where an attacker would find it."
    : picked
      ? picked.description
      : "Pick the kind of decoy to plant.";

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent size="xl">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          {result ? (
            <ArtifactView artifact={result.artifact} secret={result.secret} />
          ) : picked ? (
            <>
              <div className="space-y-1.5">
                <Label htmlFor="decoy-name">Name</Label>
                <Input
                  id="decoy-name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="decoy-placement">Placement</Label>
                <Input
                  id="decoy-placement"
                  value={placement}
                  placeholder="Where will you plant it? e.g. jenkins.tessiva.internal /var/lib/jenkins/.aws"
                  onChange={(e) => setPlacement(e.target.value)}
                />
              </div>
              <SchemaForm
                schema={picked.config_schema}
                value={config}
                onChange={setConfig}
              />
            </>
          ) : types.isLoading ? (
            <TableSkeleton rows={4} />
          ) : (
            <div className="grid gap-2 sm:grid-cols-2">
              {(types.data ?? []).map((t) => (
                <button
                  key={t.type}
                  type="button"
                  onClick={() => pick(t)}
                  className="flex items-start gap-3 rounded-md border p-3 text-left hover:bg-muted/50"
                >
                  <DecoyTypeIcon
                    type={t.type}
                    className="mt-0.5 size-4 shrink-0 text-primary"
                  />
                  <span className="space-y-0.5">
                    <span className="block text-sm font-medium">{t.name}</span>
                    <span className="block text-xs text-muted-foreground">
                      {t.description}
                    </span>
                  </span>
                </button>
              ))}
            </div>
          )}
        </DialogBody>
        <DialogFooter>
          {result ? (
            <Button size="sm" onClick={() => close(false)}>
              Done
            </Button>
          ) : picked ? (
            <>
              <Button size="sm" variant="ghost" onClick={() => setPicked(null)}>
                <ArrowLeftIcon /> Back
              </Button>
              <Button
                size="sm"
                onClick={submit}
                disabled={!name || create.isPending}
              >
                {create.isPending ? "Creating..." : "Create decoy"}
              </Button>
            </>
          ) : null}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
