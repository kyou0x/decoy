import { formatDistanceToNowStrict } from "date-fns";
import type { TokenRatio } from "@/client/types.gen";

export function relative(iso: string | null | undefined): string {
  if (!iso) return "never";
  return `${formatDistanceToNowStrict(new Date(iso))} ago`;
}

export function absolute(iso: string | null | undefined): string {
  if (!iso) return "";
  return new Date(iso).toLocaleString();
}

export function formatDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || seconds < 0) return "n/a";
  if (seconds < 60) return `${Math.round(seconds)}s`;
  if (seconds < 3600) return `${Math.round(seconds / 60)}m`;
  return `${(seconds / 3600).toFixed(1)}h`;
}

/** "4 bytes/token (default)" or "3.62 bytes/token (lab-calibrated, claude, 40 samples)". */
export function tokenRatioText(r: TokenRatio | undefined): string {
  const value = r?.bytes_per_token ?? 4;
  if (r?.source !== "lab_calibrated") return `${value} bytes/token (default)`;
  return `${value.toFixed(2)} bytes/token (lab-calibrated, ${r.family}, ${r.samples ?? 0} samples)`;
}

export function titleCase(s: string): string {
  const t = s.replace(/[_.]/g, " ");
  return t.charAt(0).toUpperCase() + t.slice(1);
}

export function downloadText(filename: string, content: string, type: string) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
