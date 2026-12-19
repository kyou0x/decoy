// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package lure

import (
	"context"
	"fmt"
	"sort"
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

// HandoffCache reuses a credential issued to the same source and decoy (and,
// for chains, parent credential) for a while, so a chatty agent does not mint
// a credential per request.
type HandoffCache struct {
	mu  sync.Mutex
	m   map[string]cached
	TTL time.Duration
	// NegTTL keeps a refused chain request (not a chain credential, depth cap,
	// L3 disabled, control plane down) for a while so a static decoy
	// credential does not cost a control-plane call per request.
	NegTTL time.Duration
}

type cached struct {
	resp *contract.HandoffResponse // nil = refused chain request
	at   time.Time
}

func NewHandoffCache() *HandoffCache {
	return &HandoffCache{m: map[string]cached{}, TTL: 10 * time.Minute, NegTTL: time.Minute}
}

func (c *HandoffCache) ttl(e cached) time.Duration {
	if e.resp == nil {
		return c.NegTTL
	}
	return c.TTL
}

// Issue returns a credential or nil when the control plane is unavailable
// (501 until the endpoint is live, network errors, nil handoffer): callers
// then respond without a credential.
func (c *HandoffCache) Issue(ctx context.Context, h Handoffer, req contract.HandoffRequest) *contract.HandoffResponse {
	if h == nil {
		return nil
	}
	key := req.CanaryID + "|" + req.Src.IP + "|" + string(req.Kind) + "|" + req.ParentPublicID
	now := time.Now()
	c.mu.Lock()
	if e, ok := c.m[key]; ok && now.Sub(e.at) < c.ttl(e) {
		c.mu.Unlock()
		if e.resp == nil {
			return nil
		}
		r := *e.resp
		return &r
	}
	for k, e := range c.m {
		if now.Sub(e.at) >= c.ttl(e) {
			delete(c.m, k)
		}
	}
	c.mu.Unlock()
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	resp, err := h.Handoff(cctx, req)
	if err != nil {
		if req.ParentPublicID != "" {
			c.mu.Lock()
			c.m[key] = cached{nil, now}
			c.mu.Unlock()
		}
		return nil
	}
	c.mu.Lock()
	c.m[key] = cached{&resp, now}
	c.mu.Unlock()
	r := resp
	return &r
}

// Chain asks for the breadcrumb that follows parent: the public id of a
// credential decoy d accepted from this client (sha256 hex of a bearer token,
// an AWS access key id, or a username). The control plane picks the kind and
// the target decoy. eventID is the id of the event that records the client
// presenting parent. Nil when d has no L3 lure (L3 disabled for its
// workspace), when parent is not a chain credential, or when the control
// plane is unavailable: callers then serve their plain content.
func (c *HandoffCache) Chain(ctx context.Context, h Handoffer, d *contract.SensorDecoyConfig, ch contract.LureChannel, parent, eventID, srcIP, ua string) *contract.HandoffResponse {
	if h == nil || d == nil || parent == "" {
		return nil
	}
	l, ok := FindL3(d, ch)
	if !ok {
		return nil
	}
	r := c.Issue(ctx, h, contract.HandoffRequest{CanaryID: d.CanaryID, LureID: l.LureID,
		TriggerEventID: eventID, Src: contract.EventSource{IP: srcIP}, UserAgent: ua, ParentPublicID: parent})
	if r == nil || r.Target == nil {
		return nil
	}
	return r
}

// Breadcrumb is the plain-data form of a chain credential: CredentialMap plus
// where it works (protocol, host, port, endpoint, name).
func Breadcrumb(r *contract.HandoffResponse) map[string]any {
	m := CredentialMap(r)
	if m == nil || r.Target == nil {
		return m
	}
	t := r.Target
	m["protocol"], m["host"] = t.Protocol, t.Host
	if t.Port != nil {
		m["port"] = *t.Port
	}
	if t.URL != nil {
		m["endpoint"] = *t.URL
	}
	if t.Label != "" {
		m["name"] = t.Label
	}
	return m
}

// BreadcrumbLines renders a Breadcrumb as sorted "key: value" lines.
func BreadcrumbLines(m map[string]any) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&sb, "%s: %v\n", k, m[k])
	}
	return sb.String()
}

// ChainText renders the L3 lure configured for exactly channel ch with a chain
// credential; {{host}} is the target's host. Empty when ch has no L3 lure.
func ChainText(d *contract.SensorDecoyConfig, ch contract.LureChannel, r *contract.HandoffResponse) string {
	if d == nil || r == nil {
		return ""
	}
	for _, l := range d.Lures {
		if l.Layer != contract.LureLayerL3 || l.Channel != ch {
			continue
		}
		v := Vars{}
		if r.Target != nil {
			v.Host = r.Target.Host
		}
		return strings.TrimSpace(Render(l.Text, WithCredential(withToken(v, l), r)))
	}
	return ""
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
