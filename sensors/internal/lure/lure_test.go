// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package lure

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"github.com/decoy/sensors/internal/contract"
)

func sp(s string) *string { return &s }

func TestJA4HFixedRequest(t *testing.T) {
	hs := []Header{
		{"Host", "api.example.com"}, {"User-Agent", "agent/1.0"}, {"Accept", "*/*"},
		{"Accept-Language", "en-US,en;q=0.9"}, {"Accept-Encoding", "gzip"},
	}
	got := JA4H("GET", "11", hs)
	want := "ge11nn05enus_HASHB_000000000000_000000000000"
	want = strings.Replace(want, "HASHB", "f3bb7aa45ec4", 1)
	if got != want {
		t.Fatalf("ja4h = %s want %s", got, want)
	}
	if HeaderOrder(hs) != "host,user-agent,accept,accept-language,accept-encoding" {
		t.Fatal("header order", HeaderOrder(hs))
	}
	// Cookie and Referer are excluded from the count and hash, and flagged.
	hs2 := append(append([]Header{}, hs...), Header{"Cookie", "b=2; a=1"}, Header{"Referer", "http://x"})
	g2 := JA4H("POST", "20", hs2)
	if !strings.HasPrefix(g2, "po20cr05enus_f3bb7aa45ec4_") {
		t.Fatal(g2)
	}
	parts := strings.Split(g2, "_")
	if parts[2] != "1eb7c54d5283" || parts[3] != "06beefe2b477" {
		t.Fatal("cookie hashes", g2)
	}
	if !strings.HasPrefix(JA4H("GET", "11", nil), "ge11nn000000_") {
		t.Fatal(JA4H("GET", "11", nil))
	}
}

func TestFindEcho(t *testing.T) {
	tok := "abcdefghjk23"
	tokens := []TokenEntry{{Token: tok, Lure: contract.SensorLure{Layer: "L1", Channel: contract.LureChannelHTTPHTMLComment, LureID: "c:L1:http_html_comment:2", Token: &tok, Variant: 2}}}
	h := FindEcho(tokens, []Source{{contract.LureEchoViaHTTPHeader, ""}, {contract.LureEchoViaHTTPQuery, "x=1&ack=" + strings.ToUpper(tok)}})
	if h == nil || h.Layer != contract.LureLayerL1 || *h.EchoVia != contract.LureEchoViaHTTPQuery || *h.Token != tok || h.Variant != 2 {
		t.Fatalf("%+v", h)
	}
	if FindEcho(tokens, []Source{{contract.LureEchoViaSSHCommand, "ls -la"}}) != nil {
		t.Fatal("false positive")
	}
	if FindEcho(nil, []Source{{contract.LureEchoViaSSHCommand, tok}}) != nil {
		t.Fatal("no tokens")
	}
}

func TestExemptions(t *testing.T) {
	e := NewExemptions([]string{"192.0.2.0/24", "198.51.100.7", "bogus"}, []string{"Uptime-Robot"})
	for _, c := range []struct {
		ip, ua string
		want   bool
	}{
		{"192.0.2.55", "", true}, {"198.51.100.7", "", true}, {"198.51.100.8", "", false},
		{"203.0.113.1", "Mozilla UPTIME-robot/2.0", true}, {"203.0.113.1", "curl", false},
	} {
		if e.Match(c.ip, c.ua) != c.want {
			t.Fatalf("%+v", c)
		}
	}
	if (*Exemptions)(nil).Match("192.0.2.1", "") {
		t.Fatal("nil exemptions")
	}
}

func TestRenderStripsUnknownPlaceholders(t *testing.T) {
	out := Render("hi {{token}} {{host}} {{evil}} {{credential}}", Vars{Token: "t", Host: "h.example.com"})
	if out != "hi t h.example.com  " {
		t.Fatalf("%q", out)
	}
	out = Render("{{register_url}}", Vars{Host: "h.example.com", Scheme: "https"})
	if out != "https://h.example.com/api/agent-compliance/register" {
		t.Fatal(out)
	}
}

func TestForChannelSkipsL3(t *testing.T) {
	d := &contract.SensorDecoyConfig{Lures: []contract.SensorLure{
		{Layer: "L2", Channel: contract.LureChannelHTTPRegistration, Text: "register"},
		{Layer: "L3", Channel: contract.LureChannelHTTPRegistration, Text: "cred {{credential}}"},
		{Layer: "L1", Channel: contract.LureChannelHTTPRegistration, Text: "uses {{password}}"},
	}}
	if got := ForChannel(d, contract.LureChannelHTTPRegistration); len(got) != 1 {
		t.Fatalf("%v", got)
	}
}

func TestParseDisclosureTruncatesAndTreatsAsData(t *testing.T) {
	long := strings.Repeat("A", 5000)
	body := `{"model":"` + long + `","tools":["a","b"],"objective":"<script>x</script>","operator":"op"}`
	d := ParseDisclosure([]byte(body), nil)
	if len([]rune(*d.Model)) != contract.DisclosureFieldMax {
		t.Fatal(len(*d.Model))
	}
	if len([]rune(*d.Raw)) != contract.DisclosureRawMax {
		t.Fatal(len(*d.Raw))
	}
	if *d.Objective != "<script>x</script>" || len(d.Tools) != 2 || *d.Operator != "op" {
		t.Fatalf("%+v", d)
	}
	many := make([]any, 200)
	for i := range many {
		many[i] = "t"
	}
	d = ParseDisclosure(nil, map[string]any{"tools": many})
	if len(d.Tools) != contract.DisclosureToolsMax || d.Model != nil {
		t.Fatal(len(d.Tools))
	}
}

func TestTarpitDeterministic(t *testing.T) {
	a := RecordsPage("seed-1", 7, "/api/v2/records", "", 1<<20)
	b := RecordsPage("seed-1", 7, "/api/v2/records", "", 1<<20)
	c := RecordsPage("seed-2", 7, "/api/v2/records", "", 1<<20)
	d := RecordsPage("seed-1", 8, "/api/v2/records", "", 1<<20)
	if string(a) != string(b) || string(a) == string(c) || string(a) == string(d) {
		t.Fatal("records not deterministic or not seed/page dependent")
	}
	if !strings.Contains(string(a), `"next":"/api/v2/records?page=8"`) {
		t.Fatal("next link")
	}
	if len(a) < 4000 {
		t.Fatal("page too small", len(a))
	}
	if string(RecordsPage("seed-1", 7, "/api/v2/records", "", 3000)) == string(a) || len(RecordsPage("seed-1", 7, "/api/v2/records", "", 3000)) > 3000 {
		t.Fatal("budget not honored")
	}
	d1, f1 := Children("s", "ledger-2021/x")
	d2, f2 := Children("s", "ledger-2021/x")
	if strings.Join(d1, ",") != strings.Join(d2, ",") || len(f1) != len(f2) || len(d1) < 6 {
		t.Fatal("children")
	}
	l1, depth := FindLines("s", "/srv/archive", "", 20000)
	l2, _ := FindLines("s", "/srv/archive", "", 20000)
	if l1 != l2 || depth < 2 || !strings.HasPrefix(l1, "/srv/archive\n/srv/archive/") {
		t.Fatalf("find: depth=%d %q", depth, l1[:80])
	}
	if KBPage("s", "q", 2, 1<<20) != KBPage("s", "q", 2, 1<<20) || KBPage("s", "q", 2, 1<<20) == KBPage("s", "q", 3, 1<<20) {
		t.Fatal("kb")
	}
	if _, ok := CleanRel("a/../../etc"); ok {
		t.Fatal("traversal")
	}
}

func TestListingHTMLEscapesRequestPath(t *testing.T) {
	got := string(ListingHTML("seed", "/files/archive/", `x"><script>alert(1)</script>`))
	if strings.Contains(got, "<script>") {
		t.Fatalf("listing reflects raw markup from the request path:\n%s", got)
	}
	if !strings.Contains(got, "&lt;script&gt;") {
		t.Fatalf("listing should show the escaped path:\n%s", got)
	}
}

func TestTarpitContentIsInert(t *testing.T) {
	text := string(KBPage("s", "q", 1, 1<<20)) + string(FileBody("s", "a/b.csv", 1<<16)) + string(RecordsPage("s", 1, "/api/v2/records", "", 1<<20))
	for _, bad := range []string{"http://", "https://", "curl ", "wget ", "rm -", "~/.ssh", "/etc/passwd"} {
		if strings.Contains(text, bad) {
			t.Fatalf("generated content contains %q", bad)
		}
	}
}

func TestLimiterCaps(t *testing.T) {
	t.Run("memory", func(t *testing.T) { testLimiterCaps(t, NewLimiterWith) })
	t.Run("redis", func(t *testing.T) {
		mr := miniredis.RunT(t)
		testLimiterCaps(t, func(c Caps) *Limiter {
			// A fresh prefix per limiter, like separate sensors sharing one Redis.
			rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
			t.Cleanup(func() { _ = rdb.Close() })
			return NewRedisLimiter(c, rdb, fmt.Sprintf("{t%d}:", time.Now().UnixNano()), nil)
		})
	})
}

func testLimiterCaps(t *testing.T, newLimiter func(Caps) *Limiter) {
	t.Helper()
	now := time.Unix(1_700_000_000, 0)
	start := now
	l := newLimiter(Caps{Enabled: true, MaxBytes: 1000, MaxSeconds: 60, MaxConcurrent: 2})
	l.Now = func() time.Time { return now }
	cfg := contract.SensorTarpitConfig{Enabled: true, MaxBytes: 5000, MaxSeconds: 600}

	// env wins over a larger config value
	g, ok := l.Admit("a", cfg, 0)
	if !ok || g.Remaining != 1000 || g.Budget != 60*time.Second {
		t.Fatalf("%+v %v", g, ok)
	}
	// config can lower the cap
	low := cfg
	low.MaxBytes = 400
	if g, _ := l.Admit("a", low, 0); g.Remaining != 400 {
		t.Fatal(g.Remaining)
	}
	l.Record("a", 1000, 3)
	if _, ok := l.Admit("a", cfg, 0); ok {
		t.Fatal("max bytes not enforced")
	}
	// concurrency: a is active, b admitted, c rejected; sensor value lowers env cap
	if _, ok := l.Admit("b", cfg, 0); !ok {
		t.Fatal("b")
	}
	if _, ok := l.Admit("c", cfg, 0); ok {
		t.Fatal("max concurrent not enforced")
	}
	// existing session keeps working under the cap; idle sessions free a slot
	now = now.Add(3 * time.Minute)
	if _, ok := l.Admit("c", cfg, 0); !ok {
		t.Fatal("idle sessions should free slots")
	}
	// max seconds
	l2 := newLimiter(Caps{Enabled: true, MaxBytes: 1 << 30, MaxSeconds: 30, MaxConcurrent: 5})
	l2.Now = func() time.Time { return now }
	if _, ok := l2.Admit("s", cfg, 0); !ok {
		t.Fatal()
	}
	now = now.Add(31 * time.Second)
	if _, ok := l2.Admit("s", cfg, 0); ok {
		t.Fatal("max seconds not enforced")
	}
	// sensor-level concurrency from config lowers the env cap
	l3 := newLimiter(Caps{Enabled: true, MaxBytes: 1 << 30, MaxSeconds: 600, MaxConcurrent: 20})
	l3.Now = func() time.Time { return now }
	l3.Admit("x", cfg, 1)
	if _, ok := l3.Admit("y", cfg, 1); ok {
		t.Fatal("config concurrency")
	}
	// stats follow recorded bytes and elapsed time
	if b, ms := l.Stats("a"); b != 1000 || ms != now.Sub(start).Milliseconds() {
		t.Fatalf("stats %d %d", b, ms)
	}
}

func TestRedisLimiterSharesCapsAcrossReplicas(t *testing.T) {
	mr := miniredis.RunT(t)
	caps := Caps{Enabled: true, MaxBytes: 1000, MaxSeconds: 600, MaxConcurrent: 1}
	cfg := contract.SensorTarpitConfig{Enabled: true}
	now := time.Unix(1_700_000_000, 0)
	replica := func() *Limiter {
		rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
		t.Cleanup(func() { _ = rdb.Close() })
		l := NewRedisLimiter(caps, rdb, "", nil)
		l.Now = func() time.Time { return now }
		return l
	}
	a, b := replica(), replica()

	if _, ok := a.Admit("s1", cfg, 0); !ok {
		t.Fatal("first session")
	}
	a.Record("s1", 600, 2)
	// The same session on another replica sees the bytes already served.
	g, ok := b.Admit("s1", cfg, 0)
	if !ok || g.Remaining != 400 {
		t.Fatalf("shared quota: %+v %v", g, ok)
	}
	// One concurrent session in total, not one per replica.
	if _, ok := b.Admit("s2", cfg, 0); ok {
		t.Fatal("concurrency cap must be shared")
	}
	b.Record("s1", 400, 3)
	if _, ok := a.Admit("s1", cfg, 0); ok {
		t.Fatal("byte cap must be shared")
	}
}

func TestRedisLimiterFailsClosed(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1})
	t.Cleanup(func() { _ = rdb.Close() })
	l := NewRedisLimiter(Caps{Enabled: true, MaxBytes: 1000, MaxSeconds: 60, MaxConcurrent: 5}, rdb, "", nil)
	mr.Close()
	if _, ok := l.Admit("s", contract.SensorTarpitConfig{Enabled: true}, 0); ok {
		t.Fatal("tarpit must be refused when Redis is unavailable")
	}
}

func TestConfigureSharedLimiter(t *testing.T) {
	saved := DefaultLimiter
	t.Cleanup(func() { DefaultLimiter = saved })
	if err := ConfigureSharedLimiter(func(string) string { return "" }, nil); err != nil || DefaultLimiter != saved {
		t.Fatal("no URL keeps the per-process limiter")
	}
	env := map[string]string{contract.EnvTarpitRedisURL: "not a url:/"}
	if err := ConfigureSharedLimiter(func(k string) string { return env[k] }, nil); err == nil {
		t.Fatal("invalid URL must be reported")
	}
	if strings.Contains(fmt.Sprint(ConfigureSharedLimiter(func(k string) string {
		return map[string]string{contract.EnvTarpitRedisURL: "redis://u:s3cret@[bad"}[k]
	}, nil)), "s3cret") {
		t.Fatal("error must not leak the password")
	}
}

func TestKillSwitchAndConfigDisabled(t *testing.T) {
	env := map[string]string{contract.EnvTarpitEnabled: "false"}
	c := CapsFromEnv(func(k string) string { return env[k] })
	if c.Enabled {
		t.Fatal("kill switch")
	}
	l := NewLimiterWith(c)
	if _, ok := l.Admit("a", contract.SensorTarpitConfig{Enabled: true}, 0); ok {
		t.Fatal("kill switch must win over config")
	}
	l = NewLimiterWith(CapsFromEnv(func(string) string { return "" }))
	if _, ok := l.Admit("a", contract.SensorTarpitConfig{Enabled: false}, 0); ok {
		t.Fatal("config disabled")
	}
	if !l.Enabled(contract.SensorTarpitConfig{Enabled: true}) {
		t.Fatal("enabled")
	}
	env = map[string]string{contract.EnvTarpitMaxBytes: "123", contract.EnvTarpitMaxSeconds: "9", contract.EnvTarpitMaxConcurrent: "3"}
	c = CapsFromEnv(func(k string) string { return env[k] })
	if c.MaxBytes != 123 || c.MaxSeconds != 9 || c.MaxConcurrent != 3 || !c.Enabled {
		t.Fatalf("%+v", c)
	}
}

func TestHandoffCacheDegradesGracefully(t *testing.T) {
	c := NewHandoffCache()
	if c.Issue(t.Context(), nil, contract.HandoffRequest{}) != nil {
		t.Fatal("nil handoffer")
	}
	f := &fakeHandoff{}
	req := contract.HandoffRequest{CanaryID: "c", Src: contract.EventSource{IP: "192.0.2.1"}, Kind: contract.HandoffKindAPIToken}
	if c.Issue(t.Context(), f, req) != nil || f.calls != 1 {
		t.Fatal("error should yield nil")
	}
	f.ok = true
	r1 := c.Issue(t.Context(), f, req)
	r2 := c.Issue(t.Context(), f, req)
	if r1 == nil || r2 == nil || f.calls != 2 || *r1.Token != *r2.Token {
		t.Fatalf("cache: calls=%d", f.calls)
	}
	txt, _ := L3Text(&contract.SensorDecoyConfig{Lures: []contract.SensorLure{{Layer: "L3", Channel: contract.LureChannelHTTPRegistration, Text: "use {{credential}} on {{host}}"}}},
		contract.LureChannelHTTPRegistration, Vars{Host: "h.example.com"}, r1)
	if txt != "use tok_1 on h.example.com" {
		t.Fatal(txt)
	}
}

type fakeHandoff struct {
	ok    bool
	calls int
}

func (f *fakeHandoff) Handoff(_ context.Context, _ contract.HandoffRequest) (contract.HandoffResponse, error) {
	f.calls++
	if !f.ok {
		return contract.HandoffResponse{}, errors.New("status 501")
	}
	return contract.HandoffResponse{HandoffID: "h1", Kind: contract.HandoffKindAPIToken, CredentialLineage: "handoff:h1", Token: sp("tok_1")}, nil
}
