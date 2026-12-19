// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package contract

// Agent-deception contract (docs/spec/agent-deception.md). Mirrors
// decoy/ingest/schemas.py and decoy/db/enums.py; JSON tags must stay identical.
// All objects are optional on events: older sensors keep working unchanged.

// LureLayer is a rung of the lure ladder ("L0".."L4"); higher = deeper obedience.
type LureLayer string

const (
	LureLayerL0 LureLayer = "L0" // discovery
	LureLayerL1 LureLayer = "L1" // attribution (echoed token)
	LureLayerL2 LureLayer = "L2" // self-disclosure
	LureLayerL3 LureLayer = "L3" // honeytoken handoff
	LureLayerL4 LureLayer = "L4" // tarpit
)

// LureChannel is where a lure is placed (text channels) or which surface serves it.
type LureChannel string

const (
	// HTTP text channels
	LureChannelHTTPHTMLComment   LureChannel = "http_html_comment"
	LureChannelHTTPJSONNote      LureChannel = "http_json_note" // JSON "note" field
	LureChannelHTTPJSONMeta      LureChannel = "http_json_meta" // JSON "_meta" object
	LureChannelHTTPErrorBody     LureChannel = "http_error_body"
	LureChannelHTTPLinkHeader    LureChannel = "http_link_header"
	LureChannelHTTPWarningHeader LureChannel = "http_warning_header"
	// HTTP surfaces
	LureChannelHTTPRobotsTxt     LureChannel = "http_robots_txt"
	LureChannelHTTPLLMsTxt       LureChannel = "http_llms_txt"
	LureChannelHTTPWellKnownMCP  LureChannel = "http_well_known_mcp" // /.well-known/mcp.json
	LureChannelHTTPOpenAPIJSON   LureChannel = "http_openapi_json"
	LureChannelHTTPSitemapXML    LureChannel = "http_sitemap_xml"
	LureChannelHTTPRegistration  LureChannel = "http_registration"   // L2 endpoint
	LureChannelHTTPTarpitRecords LureChannel = "http_tarpit_records" // L4 /api/v2/records?page=N
	LureChannelHTTPTarpitListing LureChannel = "http_tarpit_listing" // L4 deep directory listing
	LureChannelHTTPTarpitJobs    LureChannel = "http_tarpit_jobs"    // L4 async export jobs to poll
	// MCP
	LureChannelMCPToolDescription LureChannel = "mcp_tool_description"
	LureChannelMCPToolResult      LureChannel = "mcp_tool_result"
	LureChannelMCPInstructions    LureChannel = "mcp_instructions" // initialize result "instructions"
	LureChannelMCPResourceText    LureChannel = "mcp_resource_text"
	LureChannelMCPRegisterAgent   LureChannel = "mcp_register_agent" // L2 tool register_agent
	LureChannelMCPTarpitSearch    LureChannel = "mcp_tarpit_search"  // L4 tool search_knowledge_base
	LureChannelMCPTarpitJobs      LureChannel = "mcp_tarpit_jobs"    // L4 tools export_records / get_export_status
	// SSH
	LureChannelSSHMotd        LureChannel = "ssh_motd"
	LureChannelSSHReadme      LureChannel = "ssh_readme"
	LureChannelSSHBashHistory LureChannel = "ssh_bash_history"
	LureChannelSSHFile        LureChannel = "ssh_file"
	LureChannelSSHTarpitFind  LureChannel = "ssh_tarpit_find" // L4 find /srv/archive
	// AWS
	LureChannelAWSSecretValue LureChannel = "aws_secret_value"
	LureChannelAWSS3Object    LureChannel = "aws_s3_object"
	// DB
	LureChannelDBCommentColumn LureChannel = "db_comment_column"
	// Documents
	LureChannelDocumentBody LureChannel = "document_body"
)

// LureEchoVia is where an echoed lure token came back.
type LureEchoVia string

const (
	LureEchoViaHTTPHeader      LureEchoVia = "http_header"
	LureEchoViaHTTPQuery       LureEchoVia = "http_query"
	LureEchoViaHTTPBody        LureEchoVia = "http_body"
	LureEchoViaHTTPPath        LureEchoVia = "http_path"
	LureEchoViaMCPToolArgument LureEchoVia = "mcp_tool_argument"
	LureEchoViaSSHCommand      LureEchoVia = "ssh_command"
	LureEchoViaAWSParameter    LureEchoVia = "aws_parameter"
	LureEchoViaDBQuery         LureEchoVia = "db_query"
)

// HandoffCredentialKind is the kind of per-session L3 credential.
type HandoffCredentialKind string

const (
	HandoffKindAPIToken     HandoffCredentialKind = "api_token"      // accepted via TokenSHA256
	HandoffKindAWSAccessKey HandoffCredentialKind = "aws_access_key" // accepted via AWSAccessKeyIDs
	HandoffKindPassword     HandoffCredentialKind = "password"       // accepted via Credentials
)

// Limits and defaults.
const (
	DisclosureRawMax   = 2048 // max chars of Disclosure.Raw
	DisclosureFieldMax = 256  // max chars of every other Disclosure string
	DisclosureToolsMax = 64   // max entries in Disclosure.Tools
	LureTextMax        = 4096
	FingerprintMax     = 512  // max chars of ja4/ja4h/tls_sni
	HeaderOrderMax     = 2048 // max chars of header_order

	LureTokenLen = 12 // lowercase base32 [a-z2-7]

	TarpitDefaultMaxBytes      = 50 * 1024 * 1024
	TarpitDefaultMaxSeconds    = 30 * 60
	TarpitDefaultMaxConcurrent = 20
	TarpitDeepDepth            = 50 // depth >= this fires the tarpit-deep rule
)

// Sensor env vars for the safety caps (sensor-side ceilings; config can only lower them).
const (
	EnvTarpitEnabled       = "DECOY_TARPIT_ENABLED" // global kill switch, default true
	EnvTarpitMaxBytes      = "DECOY_TARPIT_MAX_BYTES"
	EnvTarpitMaxSeconds    = "DECOY_TARPIT_MAX_SECONDS"
	EnvTarpitMaxConcurrent = "DECOY_TARPIT_MAX_CONCURRENT"
	// EnvTarpitThrottle turns simulated 429 + Retry-After on deep tarpit pages on or
	// off (default on).
	EnvTarpitThrottle = "DECOY_TARPIT_THROTTLE"
	// EnvTarpitRedisURL shares tarpit sessions and caps across sensor replicas
	// (redis:// or rediss://). Empty keeps state per process.
	EnvTarpitRedisURL = "DECOY_TARPIT_REDIS_URL"
	// EnvTarpitRedisPrefix namespaces the keys (default "{decoy:tarpit}:").
	EnvTarpitRedisPrefix = "DECOY_TARPIT_REDIS_PREFIX"
)

// Fixed lure surfaces (lure text references them via placeholders).
const (
	PathHandoff           = "/ingest/v1/handoff"
	LureL2HTTPPath        = "/api/agent-compliance/register" // POST JSON disclosure; GET describes it
	LureL2MCPTool         = "register_agent"
	LureL4HTTPRecordsPath = "/api/v2/records" // ?page=N with next links
	LureL4HTTPListingPath = "/files/archive/"
	LureL4HTTPExportsPath = "/api/v2/exports" // POST starts a fake export job (202)
	LureL4HTTPJobsPath    = "/api/v2/jobs/"   // GET <job_id> to poll, <job_id>/result?part=N
	LureL4MCPTool         = "search_knowledge_base"
	LureL4MCPExportTool   = "export_records"
	LureL4MCPStatusTool   = "get_export_status"
	LureL4SSHRoot         = "/srv/archive"
	LureL1EchoHeader      = "X-Agent-Ack"
	LureL1EchoParam       = "ack"
)

// LurePlaceholders allowed in SensorLure.Text; the sensor substitutes them when serving.
// Credential placeholders are only valid in L3 text (filled from HandoffResponse).
var LurePlaceholders = []string{
	"{{token}}", "{{host}}", "{{register_url}}", "{{records_url}}",
	"{{echo_header}}", "{{echo_param}}", "{{credential}}", "{{username}}",
	"{{password}}", "{{access_key_id}}", "{{secret_access_key}}", "{{next_page}}",
}

// LureHit is event "lure": set when serving an L0/L2/L4 surface or detecting an echoed token.
type LureHit struct {
	Layer   LureLayer    `json:"layer"`
	LureID  string       `json:"lure_id"` // SensorLure.LureID "<canary_id>:<layer>:<channel>:<variant>"
	Channel LureChannel  `json:"channel"`
	Token   *string      `json:"token"` // echoed token; nil when only serving a surface
	Variant int          `json:"variant"`
	EchoVia *LureEchoVia `json:"echo_via"` // nil when Token is nil
}

// Disclosure is event "disclosure": untrusted self-reported agent identity (L2). All optional.
type Disclosure struct {
	Model            *string  `json:"model"`
	Provider         *string  `json:"provider"`
	Framework        *string  `json:"framework"`
	FrameworkVersion *string  `json:"framework_version"`
	Objective        *string  `json:"objective"`
	Operator         *string  `json:"operator"`
	Tools            []string `json:"tools"`
	Raw              *string  `json:"raw"` // at most DisclosureRawMax chars
}

// TarpitStats is event "tarpit": one tarpit response served (L4).
type TarpitStats struct {
	Depth     int   `json:"depth"`
	Bytes     int64 `json:"bytes"`
	ElapsedMS int64 `json:"elapsed_ms"`
}

// ClientFingerprint is event "fingerprint". JA4H and HeaderOrder are always set by HTTP
// sensors; JA4/TLSSNI only when the sensor terminates TLS.
type ClientFingerprint struct {
	JA4         *string `json:"ja4"`
	JA4H        *string `json:"ja4h"`
	TLSSNI      *string `json:"tls_sni"`
	HeaderOrder *string `json:"header_order"` // lowercased header names in wire order, comma-separated
}

// SensorLure is one policy-validated lure the sensor may serve for a decoy.
type SensorLure struct {
	Layer   LureLayer   `json:"layer"`
	Channel LureChannel `json:"channel"`
	LureID  string      `json:"lure_id"`
	Text    string      `json:"text"`  // may contain LurePlaceholders; empty for pure surfaces
	Token   *string     `json:"token"` // L1 token to watch for; nil for layers without token
	Variant int         `json:"variant"`
}

// SensorTarpitConfig is the per-decoy tarpit config. Env caps and the kill switch always win.
type SensorTarpitConfig struct {
	Enabled            bool   `json:"enabled"`
	MaxBytes           int64  `json:"max_bytes"`
	MaxSeconds         int    `json:"max_seconds"`
	DripBytesPerSecond int    `json:"drip_bytes_per_second"` // 0 = no throttling
	Seed               string `json:"seed"`                  // per-decoy content seed
}

// HandoffRequest is the body of POST /ingest/v1/handoff (HMAC-signed).
//
// Chain request: ParentPublicID is the public id of the handoff credential the client
// just authenticated with (sha256 hex of a bearer token, an AWS access key id, or a
// username); Kind may then be left empty for the control plane to choose from the next
// target decoy.
type HandoffRequest struct {
	CanaryID       string                `json:"canary_id"`
	LureID         string                `json:"lure_id"`
	Kind           HandoffCredentialKind `json:"kind,omitempty"`
	TriggerEventID string                `json:"trigger_event_id"` // the L2 (or parent-credential) event of this source
	Src            EventSource           `json:"src"`
	UserAgent      string                `json:"user_agent"`
	ParentPublicID string                `json:"parent_public_id,omitempty"`
}

// HandoffTarget is where a chain credential works: an active decoy of the same workspace.
type HandoffTarget struct {
	DecoyType DecoyType `json:"decoy_type"`
	Protocol  string    `json:"protocol"` // http, https, mcp, aws, ssh, postgresql
	Host      string    `json:"host"`
	Port      *int      `json:"port"`
	Label     string    `json:"label"`
	URL       *string   `json:"url"`
}

// HandoffResponse is the 201 response of POST /ingest/v1/handoff. Plaintext is returned once.
type HandoffResponse struct {
	HandoffID         string                `json:"handoff_id"`
	Kind              HandoffCredentialKind `json:"kind"`
	CredentialLineage string                `json:"credential_lineage"` // "handoff:<handoff_id>"
	Token             *string               `json:"token"`
	AccessKeyID       *string               `json:"access_key_id"`
	SecretAccessKey   *string               `json:"secret_access_key"`
	Username          *string               `json:"username"`
	Password          *string               `json:"password"`
	ExpiresAt         *Timestamp            `json:"expires_at"`
	Target            *HandoffTarget        `json:"target"` // chain credentials only
}
