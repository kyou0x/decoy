// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

// Package contract mirrors contracts/event.schema.json (frozen). JSON tags must
// stay identical to decoy/ingest/schemas.py. UUIDs are strings (canonical
// lowercase form); timestamps are RFC 3339 UTC with milliseconds.
package contract

import "time"

// Protocol of an event.
type Protocol string

const (
	ProtocolHTTP Protocol = "http"
	ProtocolSSH  Protocol = "ssh"
	ProtocolMCP  Protocol = "mcp"
	ProtocolDNS  Protocol = "dns"
	ProtocolAWS  Protocol = "aws"
	ProtocolDB   Protocol = "db"
	ProtocolHost Protocol = "host" // honeynet host telemetry (sensor kind honeynet)
)

// Action is the normalized event action; its prefix matches the protocol.
type Action string

const (
	ActionHTTPRequest      Action = "http.request"
	ActionSSHConnect       Action = "ssh.connect"
	ActionSSHAuth          Action = "ssh.auth"
	ActionSSHCommand       Action = "ssh.command"
	ActionMCPInitialize    Action = "mcp.initialize"
	ActionMCPToolsList     Action = "mcp.tools_list"
	ActionMCPToolCall      Action = "mcp.tool_call"
	ActionMCPResourcesList Action = "mcp.resources_list"
	ActionMCPResourceRead  Action = "mcp.resource_read"
	ActionAWSAPICall       Action = "aws.api_call"
	ActionDBConnect        Action = "db.connect"
	ActionDNSQuery         Action = "dns.query"
	// Host telemetry of a honeynet cell (protocol "host").
	ActionProcessExec Action = "process.exec"
	ActionFileRead    Action = "file.read"
	ActionNetFlow     Action = "net.flow"
)

// Capture limits.
const (
	BodyPreviewMax = 4096
	HeadersMax     = 64
	BatchMax       = 100
)

// Ingest HTTP contract.
const (
	PathEvents      = "/ingest/v1/events"
	PathHeartbeat   = "/ingest/v1/heartbeat"
	PathConfig      = "/ingest/v1/config"
	SignatureHeader = "X-Decoy-Signature" // value: "sha256=" + hex(HMAC-SHA256(sensor token, raw body))
	SignaturePrefix = "sha256="
)

// TimeFormat is the wire format of timestamps (RFC 3339, milliseconds, UTC).
const TimeFormat = "2006-01-02T15:04:05.000Z07:00"

// Timestamp marshals as RFC 3339 with millisecond precision in UTC.
type Timestamp struct{ time.Time }

func (t Timestamp) MarshalJSON() ([]byte, error) {
	return []byte(`"` + t.UTC().Format(TimeFormat) + `"`), nil
}

func (t *Timestamp) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		return nil
	}
	parsed, err := time.Parse(`"`+time.RFC3339Nano+`"`, string(b))
	if err != nil {
		return err
	}
	t.Time = parsed
	return nil
}

// Now returns the current time as a Timestamp.
func Now() Timestamp { return Timestamp{time.Now().UTC()} }

type EventSource struct {
	IP   string `json:"ip"`
	Port int    `json:"port"`
}

type HTTPDetails struct {
	Method      string            `json:"method"`
	Host        string            `json:"host"`
	Path        string            `json:"path"`
	Query       string            `json:"query"`
	Headers     map[string]string `json:"headers,omitempty"` // first value per name, at most HeadersMax
	BodySHA256  string            `json:"body_sha256"`
	BodyPreview string            `json:"body_preview"` // at most BodyPreviewMax bytes
}

type SSHDetails struct {
	Username      string `json:"username"`
	Password      string `json:"password"`
	Command       string `json:"command"`
	ClientVersion string `json:"client_version"`
}

type MCPDetails struct {
	ClientName    string         `json:"client_name"`
	ClientVersion string         `json:"client_version"`
	Method        string         `json:"method"`              // JSON-RPC method, e.g. "tools/call"
	Tool          string         `json:"tool"`                // tool name, or resource URI for resources/read
	Arguments     map[string]any `json:"arguments,omitempty"` // tool call arguments
}

type AWSDetails struct {
	Service     string `json:"service"`   // sts | s3 | iam | secretsmanager
	Operation   string `json:"operation"` // e.g. GetCallerIdentity
	AccessKeyID string `json:"access_key_id"`
	Region      string `json:"region"`
}

type DBDetails struct {
	Username        string `json:"username"`
	Database        string `json:"database"`
	ApplicationName string `json:"application_name"`
}

// DNSDetails is one query received by the authoritative DNS sensor (docs/dns.md).
type DNSDetails struct {
	QName      string   `json:"qname"`       // lowercased, no trailing dot
	QType      string   `json:"qtype"`       // e.g. "A", "TXT", "NULL", "TYPE65534"
	Labels     []string `json:"labels"`      // labels left of the zone apex, leftmost first
	RCode      string   `json:"rcode"`       // e.g. "NOERROR", "NXDOMAIN", "REFUSED"
	ResolverIP string   `json:"resolver_ip"` // UDP/TCP source (the recursive resolver)
	ECS        *string  `json:"ecs"`         // EDNS Client Subnet ("203.0.113.0/24"), when sent
}

// HostFieldMax caps every HostDetails string field (bytes).
const HostFieldMax = 1024

// HostDetails is one host-telemetry observation inside a honeynet cell (Falco/Tetragon).
type HostDetails struct {
	Source        string `json:"source"` // falco | tetragon
	Rule          string `json:"rule"`
	ContainerID   string `json:"container_id"`
	ContainerName string `json:"container_name"`
	Role          string `json:"role"` // web | host | db | dc | imds
	PID           int    `json:"pid"`
	PPID          int    `json:"ppid"`
	UID           *int   `json:"uid,omitempty"`
	User          string `json:"user"`
	Exe           string `json:"exe"`
	Cmdline       string `json:"cmdline"`
	Cwd           string `json:"cwd"`
	FilePath      string `json:"file_path"`
	DstIP         string `json:"dst_ip"`
	DstPort       int    `json:"dst_port"`
	L4            string `json:"l4"` // tcp | udp
}

type ResponseDetails struct {
	Status    int `json:"status"` // HTTP status, or 0/1 (success/failure) for non-HTTP protocols
	LatencyMS int `json:"latency_ms"`
}

// Event is one sensor event. Required: EventID, OccurredAt, SensorID, Protocol, Action, Src.
type Event struct {
	EventID           string           `json:"event_id"` // UUID (v7 preferred); ingest is idempotent on it
	OccurredAt        Timestamp        `json:"occurred_at"`
	SensorID          string           `json:"sensor_id"`
	CanaryID          *string          `json:"canary_id,omitempty"`
	Protocol          Protocol         `json:"protocol"`
	Action            Action           `json:"action"`
	Src               EventSource      `json:"src"`
	HTTP              *HTTPDetails     `json:"http,omitempty"`
	SSH               *SSHDetails      `json:"ssh,omitempty"`
	MCP               *MCPDetails      `json:"mcp,omitempty"`
	AWS               *AWSDetails      `json:"aws,omitempty"`
	DB                *DBDetails       `json:"db,omitempty"`
	DNS               *DNSDetails      `json:"dns,omitempty"`
	Response          *ResponseDetails `json:"response,omitempty"`
	CredentialUsed    *string          `json:"credential_used,omitempty"`
	InstructionCanary *string          `json:"instruction_canary,omitempty"`
	// Agent deception (optional, additive).
	Lure        *LureHit           `json:"lure,omitempty"`
	Disclosure  *Disclosure        `json:"disclosure,omitempty"`
	Tarpit      *TarpitStats       `json:"tarpit,omitempty"`
	Fingerprint *ClientFingerprint `json:"fingerprint,omitempty"`
	// Exempt: the client matched the lure exemptions (plain content, no lures or tarpit).
	Exempt bool `json:"exempt,omitempty"`
	// LuresServed: SensorLure.LureID of every lure text placed in this response (L1/L2
	// text channels; at most LuresServedMax). Impressions for variant statistics only.
	LuresServed []string `json:"lures_served,omitempty"`
	// Honeynet: host telemetry, and the cell that served or observed the event.
	Host   *HostDetails `json:"host,omitempty"`
	CellID *string      `json:"cell_id,omitempty"`
}

// LuresServedMax bounds Event.LuresServed.
const LuresServedMax = 32

// EventBatch is the body of POST /ingest/v1/events (1..BatchMax events).
type EventBatch struct {
	Events []Event `json:"events"`
}

// IngestAccepted is the 202 response of POST /ingest/v1/events.
type IngestAccepted struct {
	Accepted   int `json:"accepted"`
	Duplicates int `json:"duplicates"`
}

// StrPtr is a helper for optional string fields.
func StrPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
