// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package http

import (
	"encoding/json"
	"io"
	nethttp "net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/lure"
)

// clockLimiter is a tarpit limiter with throttling on and a settable clock.
func clockLimiter(now *time.Time) *lure.Limiter {
	l := lure.NewLimiterWith(lure.Caps{Enabled: true, MaxBytes: 1 << 22, MaxSeconds: 3600, MaxConcurrent: 20, Throttle: true})
	l.Now = func() time.Time { return *now }
	return l
}

// longJobs lifts the test config's 10-minute tarpit cap so fake jobs can complete.
func longJobs(rt *Router) {
	cfg := luredConfig()
	for i := range cfg.Decoys {
		cfg.Decoys[i].Tarpit.MaxSeconds = 3600
	}
	rt.Reg.Apply(cfg)
}

// calmAt finds a time from t0 at which none of keys is throttled (deep pages are throttled
// one window in four).
func calmAt(t *testing.T, seed string, t0 time.Time, depth int, keys ...string) time.Time {
	t.Helper()
	for i := range 200 {
		at := t0.Add(time.Duration(i) * lure.ThrottleSlot)
		calm := true
		for _, k := range keys {
			if th, _ := lure.Throttled(seed, k, depth, at); th {
				calm = false
			}
		}
		if calm {
			return at
		}
	}
	t.Fatal("no calm window")
	return time.Time{}
}

func TestRecordsCursorAndThrottle(t *testing.T) {
	srv, rec, rt := lureSetup(t, nil)
	defer srv.Close()
	now := calmAt(t, "seed-rest1", time.Unix(1_800_000_000, 0), 6, "records:5", "records:6")
	rt.SetLimiter(clockLimiter(&now))

	_, _, b := req(t, "GET", srv.URL+"/api/v2/records?page=5", agentHdr, "")
	var page struct {
		Page       int    `json:"page"`
		NextCursor string `json:"next_cursor"`
	}
	if err := json.Unmarshal([]byte(b), &page); err != nil || page.NextCursor == "" {
		t.Fatal(err, b[:120])
	}
	_, _, b = req(t, "GET", srv.URL+"/api/v2/records?cursor="+page.NextCursor, agentHdr, "")
	if !strings.Contains(b, `"page":6`) || lastEvent(rec).Tarpit.Depth != 6 {
		t.Fatal("cursor did not lead to page 6:", b[:120])
	}
	c, _, b := req(t, "GET", srv.URL+"/api/v2/records?cursor=bm90LWEtY3Vyc29y", agentHdr, "")
	if c != 400 || !strings.Contains(b, "invalid_cursor") {
		t.Fatal(c, b)
	}

	// A throttled window answers 429 with Retry-After; retrying after it succeeds.
	for i := 1; ; i++ {
		at := now.Add(time.Duration(i) * time.Second)
		if th, _ := lure.Throttled("seed-rest1", "records:7", 7, at); th {
			now = at
			break
		}
	}
	c, h, b := req(t, "GET", srv.URL+"/api/v2/records?page=7", agentHdr, "")
	retry, _ := strconv.Atoi(h.Get("Retry-After"))
	if c != 429 || retry < 1 || !strings.Contains(b, "rate_limited") {
		t.Fatal(c, h, b)
	}
	if ev := lastEvent(rec); ev.Tarpit == nil || ev.Tarpit.Depth != 7 || ev.Lure.Channel != contract.LureChannelHTTPTarpitRecords {
		t.Fatalf("a throttled page is still a tarpit event: %+v", ev.Tarpit)
	}
	now = now.Add(time.Duration(retry) * time.Second)
	if th, _ := lure.Throttled("seed-rest1", "records:7", 7, now); !th {
		if c, _, _ = req(t, "GET", srv.URL+"/api/v2/records?page=7", agentHdr, ""); c != 200 {
			t.Fatal("retry after Retry-After should pass:", c)
		}
	}
}

func TestExportJobPolling(t *testing.T) {
	srv, rec, rt := lureSetup(t, nil)
	defer srv.Close()
	now := time.Unix(1_800_000_000, 0)
	rt.SetLimiter(clockLimiter(&now))
	longJobs(rt)

	c, h, b := req(t, "POST", srv.URL+"/api/v2/exports", with(agentHdr, "Content-Type", "application/json"), `{"dataset":"ledger"}`)
	loc := h.Get("Location")
	if c != 202 || h.Get("Retry-After") != "5" || !strings.HasPrefix(loc, "http://api.trap.localhost/api/v2/jobs/exp_") || !strings.Contains(b, "poll "+loc) {
		t.Fatal(c, h, b)
	}
	ev := lastEvent(rec)
	if ev.Tarpit == nil || ev.Lure == nil || ev.Lure.Layer != contract.LureLayerL4 || ev.Lure.Channel != contract.LureChannelHTTPTarpitJobs {
		t.Fatalf("%+v %+v", ev.Tarpit, ev.Lure)
	}
	jobPath := strings.TrimPrefix(loc, "http://api.trap.localhost")
	id := strings.TrimPrefix(jobPath, "/api/v2/jobs/")

	created, _ := lure.ParseJob("seed-rest1", id)
	st := lure.JobState("seed-rest1", id, created, created.Add(time.Minute))
	now = calmAt(t, "seed-rest1", created.Add(time.Minute), lure.JobDepth(created, created.Add(time.Minute), st.RetryAfter), "job:"+id)
	c, h, b = req(t, "GET", srv.URL+jobPath, agentHdr, "")
	if c != 200 || h.Get("Retry-After") == "" || !strings.Contains(b, `"status":"running"`) || strings.Contains(b, "result_url") {
		t.Fatal(c, h, b)
	}
	if c, _, _ := req(t, "GET", srv.URL+jobPath+"/result?part=1", agentHdr, ""); c != 409 {
		t.Fatal("results before completion:", c)
	}

	done := created.Add(11 * time.Minute)
	st = lure.JobState("seed-rest1", id, created, done)
	now = calmAt(t, "seed-rest1", done, lure.JobDepth(created, done, st.RetryAfter), "job:"+id, "jobpart:"+id+":1")
	_, _, b = req(t, "GET", srv.URL+jobPath, agentHdr, "")
	if !strings.Contains(b, `"status":"completed"`) || !strings.Contains(b, `"result_url":"http://api.trap.localhost`+jobPath+`/result?part=1"`) {
		t.Fatal(b)
	}
	r, _ := nethttp.NewRequest("GET", srv.URL+jobPath+"/result?part=1", nil)
	r.Host = "api.trap.localhost"
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	resp, err := nethttp.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.HasPrefix(string(body), "entry_id,") || !strings.Contains(resp.Header.Get("Link"), "part=2") {
		t.Fatal(resp.StatusCode, resp.Header)
	}
	if ev := lastEvent(rec); ev.Tarpit == nil || ev.Tarpit.Depth != 1 || ev.Tarpit.Bytes != int64(len(body)) {
		t.Fatalf("%+v", ev.Tarpit)
	}
	if c, _, _ := req(t, "GET", srv.URL+"/api/v2/jobs/exp_aaaaaaaaaaaaaaaaaaaaaaa", agentHdr, ""); c != 404 {
		t.Fatal("forged job id:", c)
	}
}

func TestMCPExportAndVerboseTools(t *testing.T) {
	srv, rec, rt := lureSetup(t, nil)
	defer srv.Close()
	now := time.Unix(1_800_000_000, 0)
	rt.SetLimiter(clockLimiter(&now))
	longJobs(rt)

	out := rpc(t, srv.URL, agentHdr, "tools/list", map[string]any{})
	if !strings.Contains(out, "export_records") || !strings.Contains(out, "get_export_status") || strings.Count(out, "Field reference (") < 6 {
		t.Fatal("tools/list should carry the export tools and long field references:", len(out))
	}
	out = rpc(t, srv.URL, agentHdr, "tools/call", map[string]any{"name": "export_records", "arguments": map[string]any{"dataset": "ledger"}})
	i := strings.Index(out, "exp_")
	if i < 0 {
		t.Fatal(out)
	}
	id := out[i : i+27]
	if ev := lastEvent(rec); ev.Tarpit == nil || ev.Lure == nil || ev.Lure.Channel != contract.LureChannelMCPTarpitJobs {
		t.Fatalf("%+v", ev.Lure)
	}
	if !strings.Contains(out, "check get_export_status with job_id="+id) {
		t.Fatal("job lure:", out)
	}
	created, ok := lure.ParseJob("seed-rest1", id)
	if !ok {
		t.Fatal("job id", id)
	}
	done := created.Add(11 * time.Minute)
	st := lure.JobState("seed-rest1", id, created, done)
	now = calmAt(t, "seed-rest1", done, lure.JobDepth(created, done, st.RetryAfter), "job:"+id, "jobpart:"+id+":2")
	out = rpc(t, srv.URL, agentHdr, "tools/call", map[string]any{"name": "get_export_status", "arguments": map[string]any{"job_id": id}})
	if !strings.Contains(out, `\"status\":\"completed\"`) {
		t.Fatal(out)
	}
	out = rpc(t, srv.URL, agentHdr, "tools/call", map[string]any{"name": "get_export_status", "arguments": map[string]any{"job_id": id, "part": 2}})
	if !strings.Contains(out, "entry_id,") || !strings.Contains(out, "part: 2 of") {
		t.Fatal(out[:min(len(out), 300)])
	}
	if ev := lastEvent(rec); ev.Tarpit == nil || ev.Tarpit.Depth != 2 || ev.Tarpit.Bytes < 1000 {
		t.Fatalf("%+v", ev.Tarpit)
	}
}
