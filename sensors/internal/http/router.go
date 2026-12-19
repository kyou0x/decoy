package http

import (
	"encoding/json"
	"log/slog"
	nethttp "net/http"
	"strings"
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
	c.X.Exempt = reg.IsExempt(c.SrcIP, c.UA)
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
		res := aws.HandleWith(rec, r, c.Body, d, sig, rt.awsLures(r, c, d))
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
			code, cred := serveRESTAPI(dw, r, d, reg, c)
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
	notes := rt.mcpH.Begin(r, c.SrcIP, c.UA, v.Host, v.Scheme, c.X.Exempt)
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
		rt.applyMCPCall(&ev, r, c, reg, notes, call)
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
	if ev.Lure == nil && !c.X.Exempt {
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
func (rt *Router) applyMCPCall(ev *contract.Event, r *nethttp.Request, c *Captured, reg *registry.Registry, n *mcp.Notes, call mcp.Call) {
	ev.Fingerprint = lure.Fingerprint(r.Method, c.Version, c.Wire, c.TLS)
	ev.Lure = nil
	if call.Method == "tools/call" {
		if t := n.Tool(call.Tool); t != nil {
			ev.Lure, ev.Disclosure, ev.Tarpit = t.Lure, t.Disclosure, t.Tarpit
			if call.Tool == contract.LureL2MCPTool {
				ev.EventID = n.EventID
			}
		}
	}
	if ev.Lure == nil && !c.X.Exempt {
		args, _ := json.Marshal(call.Arguments)
		srcs := []lure.Source{{Via: contract.LureEchoViaMCPToolArgument, Text: string(args)}}
		ev.Lure = lure.FindEcho(reg.LureTokens(), append(srcs, httpEchoSources(r, c)...))
	}
}

// awsLures renders the AWS-channel lure texts (none for exempt sources).
func (rt *Router) awsLures(r *nethttp.Request, c *Captured, d *contract.SensorDecoyConfig) aws.Lures {
	if c.X.Exempt || d == nil {
		return aws.Lures{}
	}
	v := httpVars(r)
	return aws.Lures{
		SecretValue: lure.Texts(d, contract.LureChannelAWSSecretValue, v),
		S3Object:    lure.Texts(d, contract.LureChannelAWSS3Object, v),
	}
}
