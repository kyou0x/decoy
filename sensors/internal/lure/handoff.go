package lure

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/decoy/sensors/internal/contract"
)

// Handoffer asks the control plane for a per-session L3 credential
// (POST /ingest/v1/handoff). *client.Client implements it.
type Handoffer interface {
	Handoff(ctx context.Context, req contract.HandoffRequest) (contract.HandoffResponse, error)
}

// HandoffCache reuses a credential issued to the same source and decoy for a
// while, so a chatty agent does not mint a credential per request.
type HandoffCache struct {
	mu  sync.Mutex
	m   map[string]cached
	TTL time.Duration
}

type cached struct {
	resp contract.HandoffResponse
	at   time.Time
}

func NewHandoffCache() *HandoffCache {
	return &HandoffCache{m: map[string]cached{}, TTL: 10 * time.Minute}
}

// Issue returns a credential or nil when the control plane is unavailable
// (501 until the endpoint is live, network errors, nil handoffer): callers
// then respond without a credential.
func (c *HandoffCache) Issue(ctx context.Context, h Handoffer, req contract.HandoffRequest) *contract.HandoffResponse {
	if h == nil {
		return nil
	}
	key := req.CanaryID + "|" + req.Src.IP + "|" + string(req.Kind)
	now := time.Now()
	c.mu.Lock()
	if e, ok := c.m[key]; ok && now.Sub(e.at) < c.TTL {
		c.mu.Unlock()
		r := e.resp
		return &r
	}
	for k, e := range c.m {
		if now.Sub(e.at) >= c.TTL {
			delete(c.m, k)
		}
	}
	c.mu.Unlock()
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	resp, err := h.Handoff(cctx, req)
	if err != nil {
		return nil
	}
	c.mu.Lock()
	c.m[key] = cached{resp, now}
	c.mu.Unlock()
	return &resp
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// WithCredential fills the credential placeholders of v from a handoff.
func WithCredential(v Vars, r *contract.HandoffResponse) Vars {
	if r == nil {
		return v
	}
	v.HasCredential = true
	v.Username, v.Password = deref(r.Username), deref(r.Password)
	v.AccessKeyID, v.SecretAccessKey = deref(r.AccessKeyID), deref(r.SecretAccessKey)
	switch {
	case r.Token != nil:
		v.Credential = *r.Token
	case r.AccessKeyID != nil:
		v.Credential = *r.AccessKeyID
	default:
		v.Credential = v.Password
	}
	return v
}

// CredentialMap is the plain-data description of an issued credential.
func CredentialMap(r *contract.HandoffResponse) map[string]any {
	if r == nil {
		return nil
	}
	m := map[string]any{"type": string(r.Kind)}
	put := func(k string, p *string) {
		if p != nil {
			m[k] = *p
		}
	}
	put("token", r.Token)
	put("access_key_id", r.AccessKeyID)
	put("secret_access_key", r.SecretAccessKey)
	put("username", r.Username)
	put("password", r.Password)
	if r.ExpiresAt != nil {
		m["expires_at"] = r.ExpiresAt.UTC().Format(contract.TimeFormat)
	}
	return m
}

// L3Text renders the configured L3 lure text for a channel with the issued
// credential. Empty when no L3 lure is configured or no credential exists.
func L3Text(d *contract.SensorDecoyConfig, ch contract.LureChannel, v Vars, r *contract.HandoffResponse) (string, *contract.SensorLure) {
	if r == nil {
		return "", nil
	}
	l, ok := FindL3(d, ch)
	if !ok {
		return "", nil
	}
	t := strings.TrimSpace(Render(l.Text, WithCredential(withToken(v, l), r)))
	return t, &l
}
