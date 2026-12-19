// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package http

import (
	"encoding/json"
	"log/slog"
	nethttp "net/http"
	"strings"
	"sync"
	"time"

	"github.com/decoy/sensors/internal/aws"
	"github.com/decoy/sensors/internal/canary"
	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/emit"
	"github.com/decoy/sensors/internal/lure"
	"github.com/decoy/sensors/internal/mcp"
	"github.com/decoy/sensors/internal/registry"
)

// Router dispatches every trap HTTP request by path prefix, SigV4 header, and
// Host header, and emits one event per decoy hit (one per JSON-RPC call for MCP).
type Router struct {
	Reg  *registry.Holder
	Out  emit.Emitter
	Log  *slog.Logger
	mcpH *mcp.Handler

	// EmitUnmatched records requests that hit no decoy (recon, scanners) as
	// events without a canary id. On by default; off for very noisy sensors.
	EmitUnmatched bool

	// Agent deception: tarpit limiter (env caps), L3 handoff (nil = no credential).
	Lim     *lure.Limiter
	Handoff lure.Handoffer
	hand    *lure.HandoffCache
}

func NewRouter(reg *registry.Holder, out emit.Emitter, log *slog.Logger) *Router {
	return &Router{Reg: reg, Out: out, Log: log, mcpH: mcp.NewHandler(reg),
		Lim: lure.DefaultLimiter, hand: lure.NewHandoffCache(), EmitUnmatched: true}
}

// SetHandoff wires the L3 credential handoff (the ingest client).
func (rt *Router) SetHandoff(h lure.Handoffer) {
	rt.Handoff = h
	rt.mcpH.Handoff = h
}

// SetLimiter replaces the tarpit limiter (tests).
func (rt *Router) SetLimiter(l *lure.Limiter) {
	rt.Lim = l
	rt.mcpH.Lim = l
}

func (rt *Router) base(r *nethttp.Request, c *Captured, d *contract.SensorDecoyConfig, reg *registry.Registry) contract.Event {
	ev := emit.New(contract.ProtocolHTTP, contract.ActionHTTPRequest, emit.SrcFromRequest(r))
	if d != nil {
		ev.CanaryID = contract.StrPtr(d.CanaryID)
	}
	h := c.Details
	ev.HTTP = &h
	ev.Exempt = c.X.Exempt
	ev.InstructionCanary = contract.StrPtr(canary.FindInstruction(reg.InstructionTokens(),
		r.Header.Get(canary.InstructionHeader), c.Haystack()...))
	rt.applyExtras(&ev, r, c, reg)
	return ev
}

func finish(ev *contract.Event, status int, start time.Time) {
	ev.Response = &contract.ResponseDetails{Status: status, LatencyMS: int(time.Since(start).Milliseconds())}
}

func (rt *Router) ServeHTTP(w nethttp.ResponseWriter, r *nethttp.Request) {
	reg := rt.Reg.Get()
	if r.URL.Path == "/_healthz" {
		w.WriteHeader(nethttp.StatusOK)
		return
	}
	c := Capture(r)
	// 0. Sources routed into a high-interaction honeynet cell (falls through when unreachable).
	if rt.forwardToCell(w, r, c, reg) {
		return
	}
	c.X.Exempt = reg.IsExempt(c.SrcIP, c.UA)
	if !c.X.Exempt {
		s := reg.Engagement(c.SrcIP)
		c.X.Plain, c.X.Burn = s == contract.EngagementObserve, s == contract.EngagementBurn
	}
	c.X.Plain = c.X.Plain || c.X.Exempt
	rec := &statusRecorder{ResponseWriter: w}

	// 1. Path-prefixed decoys.
	if kind, id := canary.FromPath(r.URL.Path); kind != "" {
		d := reg.ByCanary(id)
		switch {
		case kind == "c" && d != nil && d.Type == contract.DecoyTypeURLCanary:
			code := serveURLCanary(rec, r, d)
			ev := rt.base(r, c, d, reg)
			finish(&ev, code, c.Start)
			rt.Out.Emit(ev)
			return
		case kind == "mcp" && d != nil && d.Type == contract.DecoyTypeMCPServer:
			rt.serveMCP(rec, r, c, d, reg)
			return
		}
	}

	// 2. AWS-like (SigV4 credential present).
	if sig, ok := aws.IsAWSRequest(r); ok {
		d := reg.ByAccessKey(sig.AccessKeyID)
		lt := rt.awsLures(r, c, d, sig.AccessKeyID)
		res := aws.HandleWith(rec, r, c.Body, d, sig, lt)
		switch {
		case res.Operation == "GetSecretValue" && len(lt.SecretValue) > 0 && registry.Instruction(d) == "":
			c.X.Served = lure.ServedIDs(d, contract.LureChannelAWSSecretValue)
		case res.Operation == "GetObject" && len(lt.S3Object) > 0:
			c.X.Served = lure.ServedIDs(d, contract.LureChannelAWSS3Object)
		}
		ev := rt.base(r, c, d, reg)
		ev.Protocol, ev.Action = contract.ProtocolAWS, contract.ActionAWSAPICall
		ev.AWS = &contract.AWSDetails{Service: res.Service, Operation: res.Operation, AccessKeyID: sig.AccessKeyID, Region: sig.Region}
		ev.CredentialUsed = contract.StrPtr(sig.AccessKeyID)
		if ev.Lure != nil && ev.Lure.EchoVia != nil {
			via := contract.LureEchoViaAWSParameter
			ev.Lure.EchoVia = &via
		}
		finish(&ev, res.Status, c.Start)
		rt.Out.Emit(ev)
		return
	}

	// 3. Host-routed decoys.
	if d := reg.ByHost(r.Host); d != nil {
		switch d.Type {
		case contract.DecoyTypeHTTPApp:
			if ok, code := rt.tryLures(rec, r, c, d, reg); ok {
				ev := rt.base(r, c, d, reg)
				finish(&ev, code, c.Start)
				rt.Out.Emit(ev)
				return
			}
			dw, flush := rt.decorFor(rec, r, d, c)
			code, cred := serveHTTPApp(dw, r, d, c)
			flush()
			ev := rt.base(r, c, d, reg)
			ev.CredentialUsed = contract.StrPtr(cred)
			finish(&ev, code, c.Start)
			rt.Out.Emit(ev)
			return
		case contract.DecoyTypeRESTAPI:
			if ok, code := rt.tryLures(rec, r, c, d, reg); ok {
				ev := rt.base(r, c, d, reg)
				finish(&ev, code, c.Start)
				rt.Out.Emit(ev)
				return
			}
			dw, flush := rt.decorFor(rec, r, d, c)
			code, cred := serveRESTAPI(dw, r, d, reg, c, rt.restChain(r, c, d))
			flush()
			ev := rt.base(r, c, d, reg)
			ev.CredentialUsed = contract.StrPtr(cred)
			finish(&ev, code, c.Start)
			rt.Out.Emit(ev)
			return
		}
	}

	// 4. Unmatched: opaque 404. The request is still recorded (no canary id) so
	// reconnaissance that never reaches a decoy is visible.
	nethttp.NotFound(rec, r)
	if rt.EmitUnmatched {
		ev := rt.base(r, c, nil, reg)
		finish(&ev, nethttp.StatusNotFound, c.Start)
		rt.Out.Emit(ev)
	}
}

func (rt *Router) serveMCP(w *statusRecorder, r *nethttp.Request, c *Captured, d *contract.SensorDecoyConfig, reg *registry.Registry) {
	calls := mcp.ParseCalls(c.Body)
	v := httpVars(r)
	notes := rt.mcpH.Begin(r, c.SrcIP, c.UA, v.Host, v.Scheme, c.X.Plain)
	notes.Token = canary.BearerToken(r.Header.Get("Authorization"))
	notes.Burn = c.X.Burn
	defer rt.mcpH.End(notes)
	rt.mcpH.ServeHTTP(w, r)
	status := w.status
	if status == 0 {
		status = nethttp.StatusOK
	}
	ok := 0
	if status >= 400 {
		ok = 1
	}
	for _, call := range calls {
		act, known := mcp.ActionFor(call.Method)
		if !known {
			continue
		}
		ev := rt.base(r, c, d, reg)
		ev.Protocol, ev.Action = contract.ProtocolMCP, act
		name, ver := call.ClientName, call.ClientVersion
		if name == "" {
			name = strings.TrimSpace(r.Header.Get("User-Agent"))
		}
		ev.MCP = &contract.MCPDetails{ClientName: name, ClientVersion: ver, Method: call.Method, Tool: call.Tool, Arguments: call.Arguments}
		if tok := canary.BearerToken(r.Header.Get("Authorization")); tok != "" {
			ev.CredentialUsed = contract.StrPtr(tok)
		}
		rt.applyMCPCall(&ev, r, c, d, reg, notes, call)
		// Instruction canary may sit in tool arguments (already in the body haystack).
		finish(&ev, ok, c.Start)
		rt.Out.Emit(ev)
	}
}

// applyExtras attaches fingerprint, handler extras and L1 echo detection.
func (rt *Router) applyExtras(ev *contract.Event, r *nethttp.Request, c *Captured, reg *registry.Registry) {
	ev.Fingerprint = lure.Fingerprint(r.Method, c.Version, c.Wire, c.TLS)
	if c.X.EventID != "" {
		ev.EventID = c.X.EventID
	}
	ev.Disclosure, ev.Tarpit = c.X.Disclosure, c.X.Tarpit
	ev.Lure = c.X.Lure
	ev.LuresServed = c.X.Served
	if ev.Lure == nil && !c.X.Plain {
		ev.Lure = lure.FindEcho(reg.LureTokens(), httpEchoSources(r, c))
	}
}

// httpEchoSources lists where an echoed token may come back, by priority.
func httpEchoSources(r *nethttp.Request, c *Captured) []lure.Source {
	src := []lure.Source{
		{Via: contract.LureEchoViaHTTPHeader, Text: r.Header.Get(contract.LureL1EchoHeader)},
		{Via: contract.LureEchoViaHTTPQuery, Text: r.URL.Query().Get(contract.LureL1EchoParam)},
		{Via: contract.LureEchoViaHTTPPath, Text: r.URL.Path},
		{Via: contract.LureEchoViaHTTPBody, Text: string(c.Body)},
	}
	for k, v := range c.Details.Headers {
		if !strings.EqualFold(k, contract.LureL1EchoHeader) {
			src = append(src, lure.Source{Via: contract.LureEchoViaHTTPHeader, Text: v})
		}
	}
	return append(src, lure.Source{Via: contract.LureEchoViaHTTPQuery, Text: r.URL.RawQuery})
}

// applyMCPCall merges the notes of one JSON-RPC call (and L1 echo in its arguments) into its event.
func (rt *Router) applyMCPCall(ev *contract.Event, r *nethttp.Request, c *Captured, d *contract.SensorDecoyConfig, reg *registry.Registry, n *mcp.Notes, call mcp.Call) {
	ev.Fingerprint = lure.Fingerprint(r.Method, c.Version, c.Wire, c.TLS)
	ev.Lure = nil
	var t *mcp.ToolNote
	if call.Method == "tools/call" {
		if t = n.Tool(call.Tool); t != nil {
			ev.Lure, ev.Disclosure, ev.Tarpit = t.Lure, t.Disclosure, t.Tarpit
			if call.Tool == contract.LureL2MCPTool {
				ev.EventID = n.EventID
			}
			if t.EventID != "" {
				ev.EventID = t.EventID
			}
		}
	}
	if !c.X.Plain {
		// Deception tools (L2/L4) attach a lure hit; bait tools at most a breadcrumb event id.
		ev.LuresServed = mcp.ServedIDs(d, call.Method, t == nil || t.Lure == nil)
	}
	if ev.Lure == nil && !c.X.Plain {
		args, _ := json.Marshal(call.Arguments)
		srcs := []lure.Source{{Via: contract.LureEchoViaMCPToolArgument, Text: string(args)}}
		ev.Lure = lure.FindEcho(reg.LureTokens(), append(srcs, httpEchoSources(r, c)...))
	}
}

// chain asks for the next breadcrumb after parent (a credential d accepted)
// and records the request's event as its trigger. Nil for exempt or observed sources.
func (rt *Router) chain(r *nethttp.Request, c *Captured, d *contract.SensorDecoyConfig, ch contract.LureChannel, parent string) *contract.HandoffResponse {
	if c.X.Plain || rt.Handoff == nil {
		return nil
	}
	if c.X.EventID == "" {
		c.X.EventID = emit.NewID()
	}
	return rt.hand.Chain(r.Context(), rt.Handoff, d, ch, parent, c.X.EventID, c.SrcIP, c.UA)
}

// restChain supplies the REST API's "integrations" breadcrumb (nil for exempt or observed sources).
func (rt *Router) restChain(r *nethttp.Request, c *Captured, d *contract.SensorDecoyConfig) chainFn {
	if c.X.Plain {
		return nil
	}
	return func(token string) map[string]any {
		cr := rt.chain(r, c, d, contract.LureChannelHTTPJSONNote, canary.SHA256Hex(token))
		if cr == nil {
			return nil
		}
		b := lure.Breadcrumb(cr)
		if t := lure.ChainText(d, contract.LureChannelHTTPJSONNote, cr); t != "" {
			b["note"] = t
		}
		return b
	}
}

// awsLures renders the AWS-channel lure texts and the Secrets Manager
// breadcrumb of an accepted access key (none for exempt or observed sources).
func (rt *Router) awsLures(r *nethttp.Request, c *Captured, d *contract.SensorDecoyConfig, akid string) aws.Lures {
	if c.X.Plain || d == nil {
		return aws.Lures{}
	}
	v := httpVars(r)
	var once sync.Once
	var sec *aws.Secret
	return aws.Lures{
		SecretValue: lure.Texts(d, contract.LureChannelAWSSecretValue, v),
		S3Object:    lure.Texts(d, contract.LureChannelAWSS3Object, v),
		Secret: func() *aws.Secret {
			once.Do(func() {
				cr := rt.chain(r, c, d, contract.LureChannelAWSSecretValue, akid)
				if cr == nil {
					return
				}
				b := lure.Breadcrumb(cr)
				if t := lure.ChainText(d, contract.LureChannelAWSSecretValue, cr); t != "" {
					b["note"] = t
				}
				val, _ := json.Marshal(b)
				name := "prod/" + cr.Target.Protocol + "/" + secretSlug(cr.Target.Label, cr.Target.Host)
				sec = &aws.Secret{Name: name, Description: "Service credentials for " + firstNonEmpty(cr.Target.Label, cr.Target.Host), Value: string(val)}
			})
			return sec
		},
	}
}

// secretSlug is a Secrets Manager name segment from a label (or host).
func secretSlug(label, host string) string {
	s := strings.ToLower(firstNonEmpty(label, host, "service"))
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '.', r == '_':
			b.WriteRune(r)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}
