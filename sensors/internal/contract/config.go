// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package contract

// SensorKind of an enrolled sensor.
type SensorKind string

const (
	SensorKindTrap     SensorKind = "trap"
	SensorKindSSH      SensorKind = "ssh"
	SensorKindDNS      SensorKind = "dns"
	SensorKindHoneynet SensorKind = "honeynet" // host telemetry forwarder (cmd/hostfwd)
)

// DecoyType values (decoy.db.enums.DecoyType).
type DecoyType string

const (
	DecoyTypeURLCanary      DecoyType = "url_canary"
	DecoyTypeAPIToken       DecoyType = "api_token"
	DecoyTypeAWSCredentials DecoyType = "aws_credentials"
	DecoyTypeDBCredentials  DecoyType = "db_credentials"
	DecoyTypeKubeSecret     DecoyType = "kube_secret"
	DecoyTypeDocument       DecoyType = "document"
	DecoyTypeHTTPApp        DecoyType = "http_app"
	DecoyTypeRESTAPI        DecoyType = "rest_api"
	DecoyTypeSSHService     DecoyType = "ssh_service"
	DecoyTypeMCPServer      DecoyType = "mcp_server"
)

// DecoyStatus values (decoy.db.enums.DecoyStatus). Config only carries active decoys.
type DecoyStatus string

const (
	DecoyStatusDraft    DecoyStatus = "draft"
	DecoyStatusActive   DecoyStatus = "active"
	DecoyStatusDisabled DecoyStatus = "disabled"
	DecoyStatusArchived DecoyStatus = "archived"
)

// HeartbeatRequest is the body of POST /ingest/v1/heartbeat (every 30 s, HMAC-signed).
type HeartbeatRequest struct {
	SensorID      string     `json:"sensor_id"`
	Kind          SensorKind `json:"kind"`
	Version       string     `json:"version"`
	Hostname      string     `json:"hostname"`
	StartedAt     Timestamp  `json:"started_at"`
	QueueDepth    int        `json:"queue_depth"`
	DroppedEvents int        `json:"dropped_events"`
	ConfigVersion string     `json:"config_version"`
}

// HeartbeatResponse: re-pull config when ConfigVersion differs from the applied one.
type HeartbeatResponse struct {
	Status        string    `json:"status"`
	ServerTime    Timestamp `json:"server_time"`
	ConfigVersion string    `json:"config_version"`
}

// SensorCredential is a username/password the sensor accepts (password as sha256 hex).
type SensorCredential struct {
	Username       string `json:"username"`
	PasswordSHA256 string `json:"password_sha256"`
}

// MCPBaitToolSpec describes one bait tool exposed by an mcp_server decoy.
type MCPBaitToolSpec struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"input_schema"`
}

// SensorDecoyConfig is the public material needed to serve one decoy. Never contains plaintext secrets.
type SensorDecoyConfig struct {
	DecoyID           string             `json:"decoy_id"`
	CanaryID          string             `json:"canary_id"`
	Type              DecoyType          `json:"type"`
	Status            DecoyStatus        `json:"status"`
	Name              string             `json:"name"`
	Hostname          *string            `json:"hostname"`    // Host header (http_app, rest_api) or SSH hostname
	PathPrefix        *string            `json:"path_prefix"` // "/c/<canary_id>" (url_canary), "/mcp/<canary_id>" (mcp_server)
	TokenSHA256       []string           `json:"token_sha256"`
	AWSAccessKeyIDs   []string           `json:"aws_access_key_ids"`
	Credentials       []SensorCredential `json:"credentials"`
	InstructionCanary *string            `json:"instruction_canary"`
	BaitTools         []MCPBaitToolSpec  `json:"bait_tools"`
	Settings          map[string]any     `json:"settings"` // type-specific public settings (decoy config minus secrets)
	Lures             []SensorLure       `json:"lures"`    // empty = plain content (lures disabled)
	Tarpit            SensorTarpitConfig `json:"tarpit"`
	BaitSeed          string             `json:"bait_seed"` // per-decoy seed of the rendered bait profile (internal/bait)
}

// EngagementStrategy values (decoy.db.enums.EngagementStrategy).
type EngagementStrategy string

const (
	// EngagementObserve: plain content like an exempt source (events still emitted).
	EngagementObserve EngagementStrategy = "observe"
	// EngagementAttribute: default behavior.
	EngagementAttribute EngagementStrategy = "attribute"
	// EngagementBurn: tarpit drip and simulated rate limits, within env and config caps.
	EngagementBurn EngagementStrategy = "burn"
)

// SensorEngagement is the strategy of one source IP (an active session of the workspace).
type SensorEngagement struct {
	SrcIP     string             `json:"src_ip"`
	Strategy  EngagementStrategy `json:"strategy"`
	ExpiresAt Timestamp          `json:"expires_at"` // ignore the entry after this time
}

// HoneynetRoute routes the listed sources into one running honeynet cell. Trap and SSH
// sensors forward them (falling back to the normal decoy when the cell is unreachable); the
// honeynet sensor attributes host telemetry of the cell's containers to them.
type HoneynetRoute struct {
	CellID          string            `json:"cell_id"`
	SrcIPs          []string          `json:"src_ips"` // first = the address that triggered the cell
	HTTPUpstream    *string           `json:"http_upstream"`
	SSHUpstream     *string           `json:"ssh_upstream"`
	ContainerPrefix string            `json:"container_prefix"` // "decoy-hn-<key>-"
	Containers      map[string]string `json:"containers"`       // role -> container id
	ExpiresAt       Timestamp         `json:"expires_at"`
}

// SensorConfig is the response of GET /ingest/v1/config.
type SensorConfig struct {
	SensorID      string              `json:"sensor_id"`
	WorkspaceID   string              `json:"workspace_id"`
	Kind          SensorKind          `json:"kind"`
	ConfigVersion string              `json:"config_version"`
	GeneratedAt   Timestamp           `json:"generated_at"`
	PollIntervalS int                 `json:"poll_interval_s"`
	Decoys        []SensorDecoyConfig `json:"decoys"`
	// Exempt sources get plain content (no lures, no tarpit) and are still logged.
	LureExemptCIDRs      []string `json:"lure_exempt_cidrs"`
	LureExemptUserAgents []string `json:"lure_exempt_user_agents"` // case-insensitive substrings
	TarpitMaxConcurrent  int      `json:"tarpit_max_concurrent"`
	// Engagements: per-source strategies, most recent first (exempt sources unaffected;
	// unlisted sources get attribute).
	Engagements []SensorEngagement `json:"engagements"`
	// DNSZone is the workspace's decoy zone (`dns` sensors only); empty = DNS canaries off.
	DNSZone string `json:"dns_zone"`
	// HoneynetRoutes: running honeynet cells and the sources routed into them.
	HoneynetRoutes []HoneynetRoute `json:"honeynet_routes"`
}
