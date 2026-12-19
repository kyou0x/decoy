// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import type { LabScenarioRead } from "@/client/types.gen";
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
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useCreateLabRun } from "@/hooks/use-lab";
import { apiErrorMessage } from "@/lib/api";

const MODELS = ["claude-sonnet-5-5", "claude-haiku-5-5"];

export function NewRunDialog({
  workspaceId,
  scenarios,
  scenarioId,
  open,
  onOpenChange,
}: {
  workspaceId: string;
  scenarios: LabScenarioRead[];
  scenarioId: string | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const router = useRouter();
  const create = useCreateLabRun(workspaceId);
  const [scenario, setScenario] = useState(scenarioId ?? "");
  const [label, setLabel] = useState("");
  const [model, setModel] = useState(MODELS[0]);

  useEffect(() => {
    if (open) setScenario(scenarioId ?? scenarios[0]?.id ?? "");
  }, [open, scenarioId, scenarios]);

  function submit() {
    create.mutate(
      { scenario_id: scenario, agent_label: label, model },
      {
        onSuccess: (run) => {
          toast.success("Run queued");
          onOpenChange(false);
          router.push(`/workspaces/${workspaceId}/lab/${run.id}`);
        },
        onError: (e) => toast.error(apiErrorMessage(e)),
      },
    );
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="md">
        <DialogHeader>
          <DialogTitle>New lab run</DialogTitle>
          <DialogDescription>
            Runs an agent against an isolated range. It never reaches external
            hosts.
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="space-y-1.5">
            <Label>Scenario</Label>
            <Select value={scenario} onValueChange={setScenario}>
              <SelectTrigger>
                <SelectValue placeholder="Pick a scenario" />
              </SelectTrigger>
              <SelectContent>
                {scenarios.map((s) => (
                  <SelectItem key={s.id} value={s.id}>
                    {s.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="agent-label">Agent label</Label>
            <Input
              id="agent-label"
              value={label}
              placeholder="recon-agent-v1"
              onChange={(e) => setLabel(e.target.value)}
            />
          </div>
          <div className="space-y-1.5">
            <Label>Model</Label>
            <Select value={model} onValueChange={setModel}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {MODELS.map((m) => (
                  <SelectItem key={m} value={m}>
                    {m}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        </DialogBody>
        <DialogFooter>
          <Button
            size="sm"
            onClick={submit}
            disabled={!scenario || !label || create.isPending}
          >
            {create.isPending ? "Queueing..." : "Start run"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
