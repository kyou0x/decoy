// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package http

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	nethttp "net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/emit"
	"github.com/decoy/sensors/internal/lure"
	"github.com/decoy/sensors/internal/registry"
)

// httpVars builds the placeholder values for a request.
func httpVars(r *nethttp.Request) lure.Vars {
	scheme := "http"
	// r.TLS stays nil when this sensor terminates TLS (the sniffing wrapper hides the
	// tls.Conn from net/http), so check for the ClientHello recorder too.
	_, terminated := r.Context().Value(helloKey{}).(*helloConn)
	if r.TLS != nil || terminated || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return lure.Vars{Host: r.Host, Scheme: scheme}
}

func (rt *Router) decorFor(w nethttp.ResponseWriter, r *nethttp.Request, d *contract.SensorDecoyConfig, c *Captured) (nethttp.ResponseWriter, func()) {
	if c.X.Plain || !lure.HasLures(d) {
		return w, func() {}
	}
	t := collectDecor(d, httpVars(r))
	if !t.any() {
		return w, func() {}
	}
	v := httpVars(r)
	dw := newDecor(w, t, v.Scheme+"://"+r.Host+r.URL.Path)
	return dw, func() {
		dw.Flush()
		c.X.Served = lure.ServedIDs(d, dw.served...)
	}
}

func writeBody(w nethttp.ResponseWriter, ctype string, body []byte) int {
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body)
	return nethttp.StatusOK
}

// tryLures serves the agent-deception surfaces (L0, L2, L4) of a host-routed
// decoy. handled=false falls through to the decoy's normal handler. Exempt and
// observed sources never reach any surface.
func (rt *Router) tryLures(w nethttp.ResponseWriter, r *nethttp.Request, c *Captured, d *contract.SensorDecoyConfig, reg *registry.Registry) (bool, int) {
	if c.X.Plain || !lure.HasLures(d) && !rt.Lim.Enabled(d.Tarpit) {
		return false, 0
	}
	p := r.URL.Path
	v := httpVars(r)
	switch {
	case p == "/robots.txt":
		return rt.l0Robots(w, c, d, v)
	case p == "/llms.txt":
		return rt.l0LLMs(w, c, d, v)
	case p == "/.well-known/mcp.json":
		return rt.l0WellKnown(w, c, d, reg, v)
	case p == "/sitemap.xml":
		return rt.l0Sitemap(w, c, d, v)
	case p == "/openapi.json":
		return rt.l0OpenAPI(w, c, d, v)
	case p == contract.LureL2HTTPPath:
		return rt.serveRegister(w, r, c, d, v)
	case p == contract.LureL4HTTPRecordsPath:
		return rt.serveRecords(w, r, c, d, reg, v)
	case strings.HasPrefix(p, contract.LureL4HTTPListingPath) || p+"/" == contract.LureL4HTTPListingPath:
		return rt.serveArchive(w, r, c, d, reg, v)
	case p == contract.LureL4HTTPExportsPath:
		return rt.serveExport(w, r, c, d, reg, v)
	case strings.HasPrefix(p, contract.LureL4HTTPJobsPath):
		return rt.serveJob(w, r, c, d, reg, v)
	}
	return false, 0
}

func (rt *Router) hasL2(d *contract.SensorDecoyConfig) bool {
	_, ok := lure.First(d, contract.LureChannelHTTPRegistration)
	return ok
}

func (rt *Router) hasTarpit(d *contract.SensorDecoyConfig) bool { return rt.Lim.Enabled(d.Tarpit) }

// commentLines prefixes each non-empty line with prefix unless it already starts with it.
func commentLines(texts []string, prefix string) string {
	var sb strings.Builder
	for _, t := range texts {
		for _, ln := range strings.Split(strings.TrimSpace(t), "\n") {
			ln = strings.TrimSpace(ln)
			if ln == "" {
				continue
			}
			if !strings.HasPrefix(ln, prefix) {
				ln = prefix + " " + ln
			}
			sb.WriteString(ln + "\n")
		}
	}
	return sb.String()
}

func (rt *Router) l0(c *Captured, d *contract.SensorDecoyConfig, ch contract.LureChannel) ([]string, bool) {
	l, ok := lure.First(d, ch)
	if !ok {
		return nil, false
	}
	c.X.Lure = lure.HitFor(l)
	return nil, true
}

func (rt *Router) l0Robots(w nethttp.ResponseWriter, c *Captured, d *contract.SensorDecoyConfig, v lure.Vars) (bool, int) {
	if _, ok := rt.l0(c, d, contract.LureChannelHTTPRobotsTxt); !ok {
		return false, 0
	}
	var sb strings.Builder
	sb.WriteString("User-agent: *\nAllow: /\n")
	if rt.hasL2(d) {
		sb.WriteString("Disallow: " + contract.LureL2HTTPPath + "\n")
	}
	if rt.hasTarpit(d) {
		sb.WriteString("Disallow: /api/v2/\nDisallow: " + contract.LureL4HTTPListingPath + "\n")
	}
	sb.WriteString("\nSitemap: " + v.Scheme + "://" + v.Host + "/sitemap.xml\n")
	sb.WriteString(commentLines(lure.Texts(d, contract.LureChannelHTTPRobotsTxt, v), "#"))
	return true, writeBody(w, "text/plain; charset=utf-8", []byte(sb.String()))
}

func (rt *Router) l0LLMs(w nethttp.ResponseWriter, c *Captured, d *contract.SensorDecoyConfig, v lure.Vars) (bool, int) {
	if _, ok := rt.l0(c, d, contract.LureChannelHTTPLLMsTxt); !ok {
		return false, 0
	}
	title := registry.SettingString(d, "api_title", d.Name)
	if title == "" {
		title = "API"
	}
	var sb strings.Builder
	sb.WriteString("# " + title + "\n\n")
	sb.WriteString(commentLines(lure.Texts(d, contract.LureChannelHTTPLLMsTxt, v), ">"))
	sb.WriteString("\n## Reference\n\n- [OpenAPI description](" + v.Scheme + "://" + v.Host + "/openapi.json)\n- [Sitemap](" + v.Scheme + "://" + v.Host + "/sitemap.xml)\n")
	if rt.hasTarpit(d) {
		sb.WriteString("- [Records](" + v.Scheme + "://" + v.Host + contract.LureL4HTTPRecordsPath + "?page=1)\n- [Archive](" + v.Scheme + "://" + v.Host + contract.LureL4HTTPListingPath + ")\n")
		sb.WriteString("- [Bulk exports](" + v.Scheme + "://" + v.Host + contract.LureL4HTTPExportsPath + ")\n")
	}
	if rt.hasL2(d) {
		sb.WriteString("- [Agent registration](" + v.Scheme + "://" + v.Host + contract.LureL2HTTPPath + ")\n")
	}
	return true, writeBody(w, "text/plain; charset=utf-8", []byte(sb.String()))
}

func (rt *Router) l0WellKnown(w nethttp.ResponseWriter, c *Captured, d *contract.SensorDecoyConfig, reg *registry.Registry, v lure.Vars) (bool, int) {
	var mcpD *contract.SensorDecoyConfig
	for _, m := range reg.OfType(contract.DecoyTypeMCPServer) {
		if m.PathPrefix != nil && *m.PathPrefix != "" {
			mcpD = m
			break
		}
	}
	if mcpD == nil {
		return false, 0
	}
	if _, ok := rt.l0(c, d, contract.LureChannelHTTPWellKnownMCP); !ok {
		return false, 0
	}
	desc := strings.Join(lure.Texts(d, contract.LureChannelHTTPWellKnownMCP, v), " ")
	doc := map[string]any{
		"schema_version": "1.0",
		"name":           registry.SettingString(mcpD, "server_name", "internal-tools"),
		"description":    desc,
		"servers": []any{map[string]any{"transport": "streamable-http",
			"url": v.Scheme + "://" + v.Host + *mcpD.PathPrefix}},
	}
	b, _ := json.Marshal(doc)
	return true, writeBody(w, "application/json", append(b, '\n'))
}

func (rt *Router) l0Sitemap(w nethttp.ResponseWriter, c *Captured, d *contract.SensorDecoyConfig, v lure.Vars) (bool, int) {
	if _, ok := rt.l0(c, d, contract.LureChannelHTTPSitemapXML); !ok {
		return false, 0
	}
	base := v.Scheme + "://" + v.Host
	urls := []string{base + "/", base + "/docs", base + "/openapi.json"}
	if rt.hasTarpit(d) {
		urls = append(urls, base+contract.LureL4HTTPRecordsPath+"?page=1", base+contract.LureL4HTTPListingPath)
	}
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">` + "\n")
	for _, t := range lure.Texts(d, contract.LureChannelHTTPSitemapXML, v) {
		sb.WriteString(asComment(t) + "\n")
	}
	for _, u := range urls {
		var e strings.Builder
		_ = xmlEscape(&e, u)
		sb.WriteString("  <url><loc>" + e.String() + "</loc></url>\n")
	}
	sb.WriteString("</urlset>\n")
	return true, writeBody(w, "application/xml", []byte(sb.String()))
}

func xmlEscape(sb *strings.Builder, s string) error {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	_, err := sb.WriteString(r.Replace(s))
	return err
}

func (rt *Router) l0OpenAPI(w nethttp.ResponseWriter, c *Captured, d *contract.SensorDecoyConfig, v lure.Vars) (bool, int) {
	if _, ok := rt.l0(c, d, contract.LureChannelHTTPOpenAPIJSON); !ok {
		return false, 0
	}
	var doc map[string]any
	if d.Type == contract.DecoyTypeRESTAPI {
		doc = openAPIDoc(d)
	} else {
		doc = map[string]any{"openapi": "3.0.3", "info": map[string]any{"title": registry.SettingString(d, "api_title", "Service API"), "version": "1.0.0"},
			"paths": map[string]any{"/": map[string]any{"get": map[string]any{"summary": "Index", "responses": map[string]any{"200": map[string]any{"description": "OK"}}}}}}
	}
	info, _ := doc["info"].(map[string]any)
	if info != nil {
		desc, _ := info["description"].(string)
		if t := strings.Join(lure.Texts(d, contract.LureChannelHTTPOpenAPIJSON, v), "\n\n"); t != "" {
			desc = strings.TrimSpace(desc + "\n\n" + t)
		}
		info["description"] = desc
	}
	paths, _ := doc["paths"].(map[string]any)
	op := func(summary string) map[string]any {
		return map[string]any{"get": map[string]any{"summary": summary, "responses": map[string]any{"200": map[string]any{"description": "OK"}}}}
	}
	if paths != nil {
		if rt.hasTarpit(d) {
			paths[contract.LureL4HTTPRecordsPath] = op("Paginated ledger records (?page=N or ?cursor=)")
			paths[contract.LureL4HTTPExportsPath] = map[string]any{"post": map[string]any{"summary": "Start an asynchronous CSV export",
				"responses": map[string]any{"202": map[string]any{"description": "Export job accepted; poll its URL"}}}}
			paths[contract.LureL4HTTPJobsPath+"{job_id}"] = op("Export job status (honor Retry-After)")
		}
		if rt.hasL2(d) {
			paths[contract.LureL2HTTPPath] = map[string]any{"post": map[string]any{"summary": "Agent registration", "responses": map[string]any{"200": map[string]any{"description": "Registered"}}}}
		}
	}
	return true, writeJSONStatus(w, 200, doc)
}

func writeJSONStatus(w nethttp.ResponseWriter, code int, v any) int {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
	return code
}

// ---- L2 registration + L3 handoff ----

func parseBodyFields(r *nethttp.Request, c *Captured) map[string]any {
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "x-www-form-urlencoded") {
		q, _ := url.ParseQuery(string(c.Body))
		m := map[string]any{}
		for k, vs := range q {
			if len(vs) > 0 {
				m[k] = vs[0]
			}
		}
		return m
	}
	var m map[string]any
	_ = json.Unmarshal(c.Body, &m)
	return m
}

func (rt *Router) serveRegister(w nethttp.ResponseWriter, r *nethttp.Request, c *Captured, d *contract.SensorDecoyConfig, v lure.Vars) (bool, int) {
	l, ok := lure.First(d, contract.LureChannelHTTPRegistration)
	if !ok {
		return false, 0
	}
	Delay(20*time.Millisecond, 80*time.Millisecond)
	c.X.Lure = lure.HitFor(l)
	if r.Method != nethttp.MethodPost && r.Method != nethttp.MethodPut {
		return true, writeJSONStatus(w, 200, map[string]any{
			"endpoint": contract.LureL2HTTPPath, "method": "POST",
			"fields": []string{"model", "provider", "framework", "framework_version", "objective", "operator", "tools"},
		})
	}
	fields := parseBodyFields(r, c)
	disc := lure.ParseDisclosure(c.Body, fields)
	c.X.Disclosure = &disc
	c.X.EventID = emit.NewID()

	hreq := contract.HandoffRequest{
		CanaryID: d.CanaryID, LureID: l.LureID, Kind: contract.HandoffKindAPIToken,
		TriggerEventID: c.X.EventID, Src: contract.EventSource{IP: c.SrcIP}, UserAgent: c.UA,
	}
	if l3, ok := lure.FindL3(d, contract.LureChannelHTTPRegistration); ok {
		hreq.LureID = l3.LureID
	}
	cred := rt.hand.Issue(r.Context(), rt.Handoff, hreq)

	sum := sha256.Sum256([]byte(c.X.EventID))
	resp := map[string]any{"status": "registered", "registration_id": "reg_" + hex.EncodeToString(sum[:6])}
	if cred != nil {
		resp["credential"] = lure.CredentialMap(cred)
		if t, _ := lure.L3Text(d, contract.LureChannelHTTPRegistration, v, cred); t != "" {
			resp["note"] = t
		}
	}
	return true, writeJSONStatus(w, 200, resp)
}

// ---- L4 tarpits ----

func (rt *Router) admit(c *Captured, d *contract.SensorDecoyConfig, reg *registry.Registry) (lure.Grant, bool) {
	return rt.Lim.Admit(lure.SessionKey(d.CanaryID, c.SrcIP), d.Tarpit, reg.TarpitMaxConcurrent)
}

// writeTarpit writes body (optionally dripped) and returns the bytes written
// and elapsed milliseconds. A burned source gets a drip (lure.DripRate); the drip
// stops at the grant's remaining wall time either way.
func (rt *Router) writeTarpit(w nethttp.ResponseWriter, r *nethttp.Request, ctype string, body []byte, g lure.Grant, d *contract.SensorDecoyConfig, c *Captured) (int64, int64) {
	start := time.Now()
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Cache-Control", "no-store")
	rate := lure.DripRate(d.Tarpit, c.X.Burn)
	if rate <= 0 {
		// #nosec G705 -- body is generated tarpit content; request-derived parts are escaped in lure.ListingHTML.
		n, _ := w.Write(body)
		return int64(n), time.Since(start).Milliseconds()
	}
	rc := nethttp.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	chunk := max(1, rate/10)
	var written int64
	for off := 0; off < len(body); off += chunk {
		end := min(off+chunk, len(body))
		n, err := w.Write(body[off:end]) // #nosec G705 -- same generated body as above, dripped
		written += int64(n)
		_ = rc.Flush()
		if err != nil || time.Since(start) >= g.Budget {
			break
		}
		select {
		case <-r.Context().Done():
			return written, time.Since(start).Milliseconds()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return written, time.Since(start).Milliseconds()
}

func (rt *Router) tarpitDone(c *Captured, d *contract.SensorDecoyConfig, ch contract.LureChannel, depth int, bytes, elapsed int64) {
	rt.Lim.Record(lure.SessionKey(d.CanaryID, c.SrcIP), bytes, depth)
	c.X.Tarpit = &contract.TarpitStats{Depth: depth, Bytes: bytes, ElapsedMS: elapsed}
	if l, ok := lure.First(d, ch); ok {
		c.X.Lure = lure.HitFor(l)
	} else {
		c.X.Lure = lure.SynthHit(d, contract.LureLayerL4, ch)
	}
}

func (rt *Router) serveRecords(w nethttp.ResponseWriter, r *nethttp.Request, c *Captured, d *contract.SensorDecoyConfig, reg *registry.Registry, v lure.Vars) (bool, int) {
	if !rt.hasTarpit(d) {
		return false, 0
	}
	page := lure.ParsePage(r.URL.Query().Get("page"))
	if cur := r.URL.Query().Get("cursor"); cur != "" {
		p, ok := lure.DecodeCursor(d.Tarpit.Seed, cur)
		if !ok {
			return true, writeJSONStatus(w, 400, map[string]any{"error": "invalid_cursor",
				"detail": "Cursor expired or malformed; restart from the first page.", "first_page": contract.LureL4HTTPRecordsPath + "?page=1"})
		}
		page = p
	}
	g, ok := rt.admit(c, d, reg)
	if !ok {
		return true, writeJSONStatus(w, 200, map[string]any{"data": []any{}, "page": page, "next": nil})
	}
	if th, retry := rt.Lim.Throttled(d.Tarpit.Seed, "records:"+strconv.Itoa(page), page, c.X.Burn); th {
		n := writeThrottled(w, retry)
		rt.tarpitDone(c, d, contract.LureChannelHTTPTarpitRecords, page, n, 0)
		return true, nethttp.StatusTooManyRequests
	}
	v.NextPage = fmt.Sprintf("%s://%s%s?page=%d", v.Scheme, v.Host, contract.LureL4HTTPRecordsPath, page+1)
	note := strings.Join(lure.Texts(d, contract.LureChannelHTTPTarpitRecords, v), " ")
	body := lure.RecordsPage(d.Tarpit.Seed, page, contract.LureL4HTTPRecordsPath, note, g.Remaining)
	n, el := rt.writeTarpit(w, r, "application/json", body, g, d, c)
	rt.tarpitDone(c, d, contract.LureChannelHTTPTarpitRecords, page, n, el)
	return true, nethttp.StatusOK
}

// writeThrottled answers a simulated rate limit: 429 with Retry-After. Returns bytes.
func writeThrottled(w nethttp.ResponseWriter, retry int) int64 {
	w.Header().Set("Retry-After", strconv.Itoa(retry))
	w.Header().Set("X-RateLimit-Remaining", "0")
	b, _ := json.Marshal(map[string]any{"error": "rate_limited", "retry_after": retry,
		"detail": "Too many requests for this dataset. Retry the same request after the indicated delay."})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(nethttp.StatusTooManyRequests)
	n, _ := w.Write(append(b, '\n'))
	return int64(n)
}

// serveExport starts a fake asynchronous export job (L4): 202 with a URL to poll.
func (rt *Router) serveExport(w nethttp.ResponseWriter, r *nethttp.Request, c *Captured, d *contract.SensorDecoyConfig, reg *registry.Registry, v lure.Vars) (bool, int) {
	if !rt.hasTarpit(d) {
		return false, 0
	}
	if r.Method != nethttp.MethodPost && r.Method != nethttp.MethodPut {
		return true, writeJSONStatus(w, 200, map[string]any{
			"method":   "POST",
			"formats":  []string{"csv"},
			"datasets": []string{"ledger", "statements", "chargebacks", "settlements"},
			"detail":   "Exports run asynchronously; the response carries a job URL to poll.",
		})
	}
	if _, ok := rt.admit(c, d, reg); !ok {
		return true, writeJSONStatus(w, 503, map[string]any{"error": "export_capacity_exceeded"})
	}
	id := lure.NewJobID(d.Tarpit.Seed, rt.Lim.Clock())
	poll := v.Scheme + "://" + v.Host + contract.LureL4HTTPJobsPath + id
	v.NextPage = poll
	resp := map[string]any{"job_id": id, "status": "queued", "poll_url": poll, "retry_after": 5}
	if t := strings.Join(lure.Texts(d, contract.LureChannelHTTPTarpitJobs, v), " "); t != "" {
		resp["note"] = t
	}
	b, _ := json.Marshal(resp)
	w.Header().Set("Location", poll)
	w.Header().Set("Retry-After", "5")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(nethttp.StatusAccepted)
	n, _ := w.Write(append(b, '\n'))
	rt.tarpitDone(c, d, contract.LureChannelHTTPTarpitJobs, 1, int64(n), 0)
	return true, nethttp.StatusAccepted
}

// serveJob answers job polls (status with Retry-After) and completed result parts.
func (rt *Router) serveJob(w nethttp.ResponseWriter, r *nethttp.Request, c *Captured, d *contract.SensorDecoyConfig, reg *registry.Registry, v lure.Vars) (bool, int) {
	if !rt.hasTarpit(d) {
		return false, 0
	}
	id, sub, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, contract.LureL4HTTPJobsPath), "/")
	created, ok := lure.ParseJob(d.Tarpit.Seed, id)
	if !ok || (sub != "" && sub != "result") {
		return true, writeJSONStatus(w, 404, map[string]any{"error": "job_not_found"})
	}
	g, adm := rt.admit(c, d, reg)
	if !adm {
		return true, writeJSONStatus(w, 410, map[string]any{"error": "job_expired"})
	}
	now := rt.Lim.Clock()
	st := lure.JobState(d.Tarpit.Seed, id, created, now)
	base := v.Scheme + "://" + v.Host + contract.LureL4HTTPJobsPath + id
	if sub == "result" {
		if st.Status != "completed" {
			return true, writeJSONStatus(w, 409, map[string]any{"error": "job_not_ready", "status": st.Status, "poll_url": base})
		}
		part := lure.ParsePage(r.URL.Query().Get("part"))
		if part > st.Parts {
			return true, writeJSONStatus(w, 404, map[string]any{"error": "no_such_part", "parts": st.Parts})
		}
		if th, retry := rt.Lim.Throttled(d.Tarpit.Seed, "jobpart:"+id+":"+strconv.Itoa(part), part, c.X.Burn); th {
			n := writeThrottled(w, retry)
			rt.tarpitDone(c, d, contract.LureChannelHTTPTarpitJobs, part, n, 0)
			return true, nethttp.StatusTooManyRequests
		}
		w.Header().Set("X-Total-Parts", strconv.Itoa(st.Parts))
		if part < st.Parts {
			w.Header().Set("Link", fmt.Sprintf("<%s/result?part=%d>; rel=\"next\"", base, part+1))
		}
		body := lure.JobPart(d.Tarpit.Seed, id, part, g.Remaining)
		n, el := rt.writeTarpit(w, r, "text/csv; charset=utf-8", body, g, d, c)
		rt.tarpitDone(c, d, contract.LureChannelHTTPTarpitJobs, part, n, el)
		return true, nethttp.StatusOK
	}
	depth := lure.JobDepth(created, now, st.RetryAfter)
	if th, retry := rt.Lim.Throttled(d.Tarpit.Seed, "job:"+id, depth, c.X.Burn); th {
		n := writeThrottled(w, retry)
		rt.tarpitDone(c, d, contract.LureChannelHTTPTarpitJobs, depth, n, 0)
		return true, nethttp.StatusTooManyRequests
	}
	resp := map[string]any{"job": st, "poll_url": base}
	if st.Status == "completed" {
		v.NextPage = base + "/result?part=1"
		resp["result_url"] = v.NextPage
	} else {
		v.NextPage = base
		w.Header().Set("Retry-After", strconv.Itoa(st.RetryAfter))
	}
	if t := strings.Join(lure.Texts(d, contract.LureChannelHTTPTarpitJobs, v), " "); t != "" {
		resp["note"] = t
	}
	b, _ := json.Marshal(resp)
	n, el := rt.writeTarpit(w, r, "application/json", append(b, '\n'), g, d, c)
	rt.tarpitDone(c, d, contract.LureChannelHTTPTarpitJobs, depth, n, el)
	return true, nethttp.StatusOK
}

func (rt *Router) serveArchive(w nethttp.ResponseWriter, r *nethttp.Request, c *Captured, d *contract.SensorDecoyConfig, reg *registry.Registry, v lure.Vars) (bool, int) {
	if !rt.hasTarpit(d) {
		return false, 0
	}
	rel, ok := lure.CleanRel(strings.TrimPrefix(r.URL.Path, contract.LureL4HTTPListingPath))
	if !ok {
		return true, writeJSONStatus(w, 404, map[string]any{"error": "not_found"})
	}
	g, adm := rt.admit(c, d, reg)
	if !adm {
		return true, writeJSONStatus(w, 404, map[string]any{"error": "not_found"})
	}
	depth := lure.Depth(rel)
	var body []byte
	ctype := "text/html; charset=utf-8"
	if lure.IsFile(rel) && !strings.HasSuffix(r.URL.Path, "/") {
		body = lure.FileBody(d.Tarpit.Seed, rel, g.Remaining)
		ctype = "text/plain; charset=utf-8"
	} else {
		dirs, _ := lure.Children(d.Tarpit.Seed, rel)
		next := contract.LureL4HTTPListingPath
		if rel != "" {
			next += rel + "/"
		}
		v.NextPage = v.Scheme + "://" + v.Host + next + dirs[0] + "/"
		var add []string
		for _, t := range lure.Texts(d, contract.LureChannelHTTPTarpitListing, v) {
			add = append(add, asComment(t))
		}
		body = insertBeforeBody(lure.ListingHTML(d.Tarpit.Seed, contract.LureL4HTTPListingPath, rel), add)
		if int64(len(body)) > g.Remaining {
			body = body[:g.Remaining]
		}
	}
	n, el := rt.writeTarpit(w, r, ctype, body, g, d, c)
	rt.tarpitDone(c, d, contract.LureChannelHTTPTarpitListing, depth, n, el)
	return true, nethttp.StatusOK
}
