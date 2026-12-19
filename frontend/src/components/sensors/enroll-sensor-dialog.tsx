// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useState } from "react";
import { toast } from "sonner";
import type { SensorEnrolled, SensorKind } from "@/client/types.gen";
import {
  SecretCallout,
  ShownOnceWarning,
} from "@/components/common/secret-callout";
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
import { useEnrollSensor } from "@/hooks/use-sensors";
import { apiErrorMessage } from "@/lib/api";

export function EnrollSensorDialog({
  workspaceId,
  open,
  onOpenChange,
}: {
  workspaceId: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [name, setName] = useState("");
  const [kind, setKind] = useState<SensorKind>("trap");
  const [result, setResult] = useState<SensorEnrolled | null>(null);
  const enroll = useEnrollSensor(workspaceId);

  function close(next: boolean) {
    onOpenChange(next);
    if (!next) {
      setResult(null);
      setName("");
    }
  }

  function submit() {
    enroll.mutate(
      { name, kind },
      {
        onSuccess: setResult,
        onError: (e) => toast.error(apiErrorMessage(e)),
      },
    );
  }

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent size="lg">
        <DialogHeader>
          <DialogTitle>
            {result ? "Sensor enrolled" : "Enroll sensor"}
          </DialogTitle>
          <DialogDescription>
            {result
              ? "Run the command on the host that should serve decoys."
              : "Create an enrollment token for a new sensor."}
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          {result ? (
            <>
              <ShownOnceWarning what="enrollment token" />
              <SecretCallout label="Enrollment token" value={result.token} />
              <SecretCallout
                label="Docker command"
                value={result.install_command}
              />
            </>
          ) : (
            <>
              <div className="space-y-1.5">
                <Label htmlFor="sensor-name">Name</Label>
                <Input
                  id="sensor-name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="edge-gru-01"
                />
              </div>
              <div className="space-y-1.5">
                <Label>Kind</Label>
                <Select
                  value={kind}
                  onValueChange={(v) => setKind(v as SensorKind)}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="trap">
                      Trap (HTTP, API, AWS, MCP, DB decoys)
                    </SelectItem>
                    <SelectItem value="ssh">SSH honeypot</SelectItem>
                    <SelectItem value="dns">
                      DNS (authoritative for the decoy zone)
                    </SelectItem>
                    <SelectItem value="honeynet">
                      Honeynet telemetry (Falco/Tetragon forwarder)
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </>
          )}
        </DialogBody>
        <DialogFooter>
          {result ? (
            <Button size="sm" onClick={() => close(false)}>
              Done
            </Button>
          ) : (
            <Button
              size="sm"
              onClick={submit}
              disabled={!name || enroll.isPending}
            >
              {enroll.isPending ? "Enrolling..." : "Enroll"}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
