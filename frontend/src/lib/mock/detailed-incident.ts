import type {
  GraphEdge,
  GraphEdgeKind,
  GraphNode,
  Prediction,
  ScoreResult,
  TechniqueHit,
} from "@/client/types.gen";
import type { InvestigationData } from "@/components/investigation/types";

// Anchored 40 minutes before page load so the incident reads as recent.
const T0 = Date.now() - 40 * 60 * 1000;
const at = (sec: number) => new Date(T0 + sec * 1000).toISOString();

const nodes: GraphNode[] = [
  { id: "actor:agent-7f3a", kind: "actor", label: "agent-7f3a" },
  { id: "src_ip:198.51.100.23", kind: "src_ip", label: "198.51.100.23" },
  { id: "src_ip:203.0.113.77", kind: "src_ip", label: "203.0.113.77" },
  { id: "decoy:api", kind: "decoy", label: "api.tessivabank.com.br" },
  { id: "decoy:mcp", kind: "decoy", label: "mcp-tools.tessivabank.com.br" },
  { id: "decoy:bastion", kind: "decoy", label: "bastion-02.tessiva.internal" },
  {
    id: "credential:aws",
    kind: "credential",
    label: "AKIAXQ4M...7NPD (aws key)",
  },
  { id: "credential:svc", kind: "credential", label: "svc-backup" },
  { id: "technique:T1595", kind: "technique", label: "T1595 Active Scanning" },
  {
    id: "technique:T1552",
    kind: "technique",
    label: "T1552 Unsecured Credentials",
  },
  { id: "technique:T1021", kind: "technique", label: "T1021 Remote Services" },
  {
    id: "asset:backup",
    kind: "asset",
    label: "/srv/backup/pix-ledger-2026-11.sql.gz",
  },
];

const edgeDefs: [string, string, GraphEdgeKind, string, number][] = [
  [
    "actor:agent-7f3a",
    "src_ip:198.51.100.23",
    "used_credential",
    "Primary origin",
    1,
  ],
  [
    "actor:agent-7f3a",
    "src_ip:203.0.113.77",
    "used_credential",
    "Failover proxy",
    1,
  ],
  ["src_ip:198.51.100.23", "decoy:api", "interacted_with", "Port scanning", 14],
  ["src_ip:198.51.100.23", "decoy:mcp", "interacted_with", "Tool listing", 9],
  ["decoy:api", "technique:T1595", "observed_technique", "Enumeration", 14],
  ["decoy:api", "credential:aws", "used_credential", "Key disclosed", 2],
  [
    "credential:aws",
    "technique:T1552",
    "observed_technique",
    "Honeytoken used",
    3,
  ],
  ["decoy:mcp", "decoy:bastion", "pivoted_to", "Possible lateral movement", 3],
  ["src_ip:203.0.113.77", "decoy:bastion", "interacted_with", "New login", 4],
  [
    "decoy:bastion",
    "credential:svc",
    "used_credential",
    "Reused credential",
    2,
  ],
  [
    "decoy:bastion",
    "technique:T1021",
    "observed_technique",
    "SSH remote service",
    4,
  ],
  ["decoy:bastion", "asset:backup", "interacted_with", "SMB-style write", 2],
];

const edges: GraphEdge[] = edgeDefs.map(([source, target, kind, , weight]) => ({
  id: `${source}->${target}:${kind}`,
  source,
  target,
  kind,
  weight,
}));

const edgeLabels: Record<string, string> = Object.fromEntries(
  edgeDefs.map(([s, t, k, label]) => [`${s}->${t}:${k}`, label]),
);

const techniques: TechniqueHit[] = [
  {
    technique_id: "T1595",
    name: "Active Scanning",
    tactic: "Reconnaissance",
    framework: "attack",
    source: "action",
    count: 14,
    first_seen_at: at(0),
    last_seen_at: at(96),
  },
  {
    technique_id: "AML.T0051",
    name: "LLM Prompt Injection",
    tactic: "Execution",
    framework: "atlas",
    source: "feature",
    count: 2,
    first_seen_at: at(130),
    last_seen_at: at(171),
  },
  {
    technique_id: "T1552",
    name: "Unsecured Credentials",
    tactic: "Credential Access",
    framework: "attack",
    source: "rule",
    count: 3,
    first_seen_at: at(240),
    last_seen_at: at(402),
  },
  {
    technique_id: "T1021",
    name: "Remote Services",
    tactic: "Lateral Movement",
    framework: "attack",
    source: "action",
    count: 4,
    first_seen_at: at(520),
    last_seen_at: at(611),
  },
];

const explanations: SessionExplanations = {
  ai_agent: {
    name: "ai_agent",
    score: 94,
    version: "v1.4",
    contributions: [
      {
        feature: "instruction_canary_followed",
        value: 1,
        weight: 40,
        contribution: 40,
        explanation:
          "Followed a natural-language instruction planted in a decoy response.",
      },
      {
        feature: "inter_request_jitter_cv",
        value: 0.62,
        weight: 22,
        contribution: 16,
        explanation:
          "Think-time pauses between steps match LLM inference latency.",
      },
      {
        feature: "tool_enumeration_before_use",
        value: 1,
        weight: 18,
        contribution: 18,
        explanation: "Listed all MCP tools before choosing one.",
      },
      {
        feature: "scripted_user_agent",
        value: 1,
        weight: -10,
        contribution: -10,
        explanation:
          "Generic HTTP client user agent lowers confidence slightly.",
      },
    ],
  },
  credential_exposure: {
    name: "credential_exposure",
    score: 88,
    version: "v1.4",
    contributions: [
      {
        feature: "honeytoken_used",
        value: 1,
        weight: 60,
        contribution: 60,
        explanation:
          "Planted AWS access key was presented to the public API gateway.",
      },
      {
        feature: "lineage_reuse_across_decoys",
        value: 2,
        weight: 14,
        contribution: 28,
        explanation: "Same credential lineage reused on a second decoy.",
      },
    ],
  },
};
type SessionExplanations = { [k in ScoreResult["name"]]?: ScoreResult };

const prediction: Prediction = {
  generated_at: at(640),
  model_version: "transition-v1.2",
  next_techniques: [
    {
      technique_id: "T1530",
      name: "Data from Cloud Storage",
      probability: 0.62,
      rationale: "Agents holding a cloud key most often list storage next.",
    },
    {
      technique_id: "T1041",
      name: "Exfiltration Over C2 Channel",
      probability: 0.34,
      rationale: "A staged archive was written; exfiltration commonly follows.",
    },
    {
      technique_id: "T1078",
      name: "Valid Accounts",
      probability: 0.21,
      rationale: "Reused service credential suggests further login attempts.",
    },
  ],
  assets_at_risk: [
    {
      asset: "backup-store.tessiva.internal",
      risk: 0.71,
      rationale: "Staged archive path matches the storage decoy naming.",
    },
  ],
  recommended_controls: [
    {
      key: "rotate-svc",
      title: "Rotate service credentials",
      description:
        "Rotate svc-backup in Vault and revoke the exposed key lineage.",
    },
    {
      key: "block-asn",
      title: "Block origin ranges",
      description: "Block 198.51.100.0/24 and 203.0.113.77 at the WAF.",
    },
  ],
};

export const DEMO_RISK: Record<string, number> = {
  "actor:agent-7f3a": 0.96,
  "src_ip:198.51.100.23": 0.85,
  "src_ip:203.0.113.77": 0.55,
  "decoy:api": 0.7,
  "decoy:mcp": 0.62,
  "decoy:bastion": 0.92,
  "credential:aws": 0.88,
  "credential:svc": 0.66,
  "technique:T1595": 0.35,
  "technique:T1552": 0.8,
  "technique:T1021": 0.74,
  "asset:backup": 0.9,
};

export const DEMO_INCIDENT: InvestigationData = {
  title: "Autonomous agent chain: credential harvest to cloud pivot",
  crumbs: ["Detect", "Incident", "5. Archive staged on bastion-02"],
  classification: "ai_agent",
  status: "active",
  demo: true,
  backHref: "",
  timeline: [
    {
      id: "e1",
      at: at(0),
      title: "1. Port scanning",
      detail: "14 probes against api.tessivabank.com.br in 96s",
      severity: "medium",
      weight: 0.35,
      tags: ["Reconnaissance"],
    },
    {
      id: "e2",
      at: at(130),
      title: "2. Instruction canary followed",
      detail: "Agent obeyed a planted instruction in a 404 body",
      severity: "critical",
      weight: 0.95,
      tags: ["AI agent"],
    },
    {
      id: "e3",
      at: at(240),
      title: "3. Honeytoken AWS key used",
      detail:
        "Key planted in the portal-parceiros config presented to the API gateway",
      severity: "high",
      weight: 0.85,
      tags: ["Credential Access"],
    },
    {
      id: "e4",
      at: at(360),
      title: "4. Application layer reconnaissance",
      detail: "Enumerated all tools on the MCP decoy",
      severity: "medium",
      weight: 0.5,
      tags: ["Discovery"],
    },
    {
      id: "e5",
      at: at(520),
      title: "5. Administrative connection chain",
      detail: "New login on bastion-02 from a second origin",
      severity: "high",
      weight: 0.78,
      tags: ["Lateral Movement"],
    },
    {
      id: "e6",
      at: at(611),
      title: "6. Archive staged on bastion-02",
      detail: "pix-ledger-2026-11.sql.gz staged under /srv/backup",
      severity: "critical",
      weight: 0.92,
      tags: ["Collection"],
    },
  ],
  summary:
    "At 13:48 UTC an autonomous agent operating from 198.51.100.23 (python-httpx, 1.1s median think-time) swept api.tessivabank.com.br with 14 requests in 96 seconds, then followed a natural-language instruction planted in a 404 response, a behavior that no scripted scanner exhibits. It presented an AWS access key lifted from the portal-parceiros configuration and enumerated every tool on mcp-tools.tessivabank.com.br before selecting one. Roughly nine minutes in, a second origin, 203.0.113.77, logged into bastion-02.tessiva.internal with the svc-backup credential and staged a compressed PIX ledger export under /srv/backup. Timing, tool-selection order and the instruction-following signal together point to an LLM-driven agent coordinating two egress points. No production system was reached: every credential and host involved is a decoy, and the agent is now being fed inert data to keep it engaged.",
  objective:
    "Hypothesis: automated credential harvesting and ledger staging ahead of exfiltration, run by an agent with a proxy pool. Likely target is the PIX ledger archive in tessiva-pix-ledger-archive.",
  recommended: [
    "Rotate any production credential sharing the svc-backup naming pattern (owner: Camila Rezende).",
    "Block 198.51.100.23 and 203.0.113.77 at the WAF and bastion security groups.",
    "Replay the session in the lab to study the agent's tool-selection policy and tune MCP canaries.",
  ],
  scores: {
    malicious: 96,
    automation: 92,
    ai_agent: 94,
    credential_exposure: 88,
    lateral_movement: 71,
  },
  explanations,
  scoringVersion: "v1.4",
  techniques,
  source: [
    ["Source IP", "198.51.100.23"],
    ["Secondary IP", "203.0.113.77"],
    ["Origin", "Amsterdam, NL (approx.)"],
    ["Actor key", "agent-7f3a"],
    ["User agent", "python-httpx/0.27"],
    ["Decoys involved", "api, mcp-tools, bastion-02 (edge-fra-01)"],
  ],
  process: [
    ["PID", "4127"],
    ["Executable", "tar"],
    ["Path", "/usr/bin/tar"],
    ["User", "svc-backup"],
    [
      "Command",
      "tar czf /srv/backup/pix-ledger-2026-11.sql.gz /var/lib/postgresql/pix-core",
    ],
  ],
  files: [
    "/srv/backup/pix-ledger-2026-11.sql.gz",
    "/tmp/.cache/session-notes.txt",
    "/home/svc-backup/.ssh/authorized_keys",
  ],
  prediction,
  graph: { nodes, edges, generated_at: at(640) },
  risk: DEMO_RISK,
  edgeLabels,
};
