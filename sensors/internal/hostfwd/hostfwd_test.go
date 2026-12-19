// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package hostfwd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/registry"
)

const webID = "3f2a9c1b7d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8"

func reg() *registry.Registry {
	return registry.New(contract.SensorConfig{HoneynetRoutes: []contract.HoneynetRoute{{
		CellID: "cell-1", SrcIPs: []string{"203.0.113.9", "203.0.113.10"},
		ContainerPrefix: "decoy-hn-0123456789ab-",
		Containers:      map[string]string{"web": webID, "imds": "aa11bb22cc33dd44ee55ff6600112233"},
		ExpiresAt:       contract.Timestamp{Time: time.Now().Add(time.Hour)},
	}}})
}

func TestFalcoMapping(t *testing.T) {
	cases := []struct {
		line   string
		action contract.Action
		check  func(h contract.HostDetails) bool
	}{
		{`{"rule":"Decoy cell process exec","time":"2026-12-19T10:00:00.123456789Z","tags":["decoy_process_exec"],
		  "output_fields":{"container.id":"3f2a9c1b7d4e","container.name":"decoy-hn-0123456789ab-web","evt.type":"execve",
		  "proc.cmdline":"sh -c id","proc.exepath":"/bin/busybox","proc.pid":42,"proc.ppid":7,"user.name":"app","user.uid":10001,"proc.cwd":"/app/"}}`,
			contract.ActionProcessExec, func(h contract.HostDetails) bool {
				return h.Cmdline == "sh -c id" && h.Exe == "/bin/busybox" && h.PID == 42 && h.PPID == 7 && h.UID != nil && *h.UID == 10001
			}},
		{`{"rule":"Decoy cell sensitive file read","time":"2026-12-19T10:00:01Z","tags":[],
		  "output_fields":{"container.id":"","container.name":"decoy-hn-0123456789ab-host","evt.type":"openat","fd.name":"/home/ops/.aws/credentials","proc.pid":9}}`,
			contract.ActionFileRead, func(h contract.HostDetails) bool { return h.FilePath == "/home/ops/.aws/credentials" }},
		{`{"rule":"Decoy cell outbound connection","time":"2026-12-19T10:00:02Z","tags":["decoy_net_flow"],
		  "output_fields":{"container.id":"3f2a9c1b7d4e","container.name":"decoy-hn-0123456789ab-web","evt.type":"connect","fd.sip":"169.254.169.254","fd.sport":80,"fd.l4proto":"tcp"}}`,
			contract.ActionNetFlow, func(h contract.HostDetails) bool {
				return h.DstIP == "169.254.169.254" && h.DstPort == 80 && h.L4 == "tcp"
			}},
	}
	for i, c := range cases {
		obs, ok := ParseFalco([]byte(strings.ReplaceAll(c.line, "\n", "")))
		if !ok || obs.Action != c.action || obs.Host.Source != "falco" || !c.check(obs.Host) {
			t.Fatalf("case %d: %v %+v", i, ok, obs)
		}
	}
	if _, ok := ParseFalco([]byte(`{"rule":"x","output_fields":{"evt.type":"read"}}`)); ok {
		t.Fatal("unmapped syscall accepted")
	}
	if _, ok := ParseFalco([]byte(`not json`)); ok {
		t.Fatal("garbage accepted")
	}
}

func TestTetragonMapping(t *testing.T) {
	exec := `{"process_exec":{"process":{"pid":42,"uid":0,"cwd":"/","binary":"/usr/bin/ssh","arguments":"ops@app01","docker":"3f2a9c1b7d4e5f6"},"parent":{"pid":7}},"time":"2026-12-19T10:00:00.5Z"}`
	obs, ok := ParseTetragon([]byte(exec))
	if !ok || obs.Action != contract.ActionProcessExec || obs.Host.Cmdline != "/usr/bin/ssh ops@app01" || obs.Host.PPID != 7 {
		t.Fatalf("exec %+v", obs)
	}
	file := `{"process_kprobe":{"process":{"pid":3,"binary":"/bin/cat","docker":"3f2a9c1b7d4e5f6"},"function_name":"security_file_permission","policy_name":"decoy-honeynet","args":[{"file_arg":{"path":"/etc/shadow"}},{"int_arg":4}]},"time":"2026-12-19T10:00:01Z"}`
	if obs, ok := ParseTetragon([]byte(file)); !ok || obs.Action != contract.ActionFileRead || obs.Host.FilePath != "/etc/shadow" {
		t.Fatalf("file %+v", obs)
	}
	sock := `{"process_kprobe":{"process":{"pid":3,"binary":"/usr/bin/nc","docker":"3f2a9c1b7d4e5f6"},"function_name":"tcp_connect","policy_name":"decoy-honeynet","args":[{"sock_arg":{"family":"AF_INET","protocol":"IPPROTO_TCP","saddr":"172.20.0.2","daddr":"172.20.0.5","sport":40000,"dport":445}}]},"time":"2026-12-19T10:00:02Z"}`
	if obs, ok := ParseTetragon([]byte(sock)); !ok || obs.Action != contract.ActionNetFlow || obs.Host.DstPort != 445 || obs.Host.L4 != "tcp" {
		t.Fatalf("sock %+v", obs)
	}
}

func TestAttributionToCellAttacker(t *testing.T) {
	r := reg()
	// Truncated Tetragon id and Falco 12-char id both resolve to the web container.
	for _, id := range []string{"3f2a9c1b7d4e5f6", "3f2a9c1b7d4e"} {
		ev, ok := ToEvent(Observation{Action: contract.ActionProcessExec, Time: time.Now(),
			Host: contract.HostDetails{ContainerID: id}}, r)
		if !ok || ev.Src.IP != "203.0.113.9" || *ev.CellID != "cell-1" || ev.Host.Role != "web" || ev.Protocol != contract.ProtocolHost {
			t.Fatalf("id %s: %+v", id, ev)
		}
	}
	// By container name when the id is unknown (e.g. container restarted).
	ev, ok := ToEvent(Observation{Action: contract.ActionFileRead, Host: contract.HostDetails{ContainerName: "/decoy-hn-0123456789ab-dc"}}, r)
	if !ok || ev.Host.Role != "dc" {
		t.Fatalf("by name %+v", ev)
	}
	// Containers outside any cell (the sensors themselves, Falco, other hosts) are dropped.
	if _, ok := ToEvent(Observation{Host: contract.HostDetails{ContainerID: "ffffffffffff", ContainerName: "decoy-trap"}}, r); ok {
		t.Fatal("unattributed telemetry forwarded")
	}
	// A short id must not match by prefix of a longer one.
	if _, ok := ToEvent(Observation{Host: contract.HostDetails{ContainerID: "3f2a"}}, r); ok {
		t.Fatal("ambiguous short id matched")
	}
}

func TestLimiterCapsPerCellPerSecond(t *testing.T) {
	l := &Limiter{PerSecond: 2}
	now := time.Unix(1000, 0)
	got := []bool{l.Allow("a", now), l.Allow("a", now), l.Allow("a", now), l.Allow("b", now), l.Allow("a", now.Add(time.Second))}
	want := []bool{true, true, false, true, true}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("allow %v, want %v", got, want)
		}
	}
	if l.Dropped != 1 {
		t.Fatal("dropped", l.Dropped)
	}
}

func TestFollowReadsAppendedLinesAndTruncation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var lines []string
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = Follow(ctx, path, false, 10*time.Millisecond, func(b []byte) {
			mu.Lock()
			lines = append(lines, strings.TrimSpace(string(b)))
			mu.Unlock()
		})
		close(done)
	}()
	wait := func(n int) []string {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			got := append([]string(nil), lines...)
			mu.Unlock()
			if len(got) >= n {
				return got
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("timed out with %v", lines)
		return nil
	}
	time.Sleep(50 * time.Millisecond)
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString(`{"a":1}` + "\n" + `{"b":`)
	_ = f.Close()
	if got := wait(1); got[0] != `{"a":1}` {
		t.Fatalf("got %v (the pre-existing line must be skipped)", got)
	}
	f, _ = os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString("2}\n")
	_ = f.Close()
	if got := wait(2); got[1] != `{"b":2}` {
		t.Fatalf("partial line not joined: %v", got)
	}
	if err := os.WriteFile(path, []byte("new\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := wait(3); got[2] != "new" {
		t.Fatalf("truncation not followed: %v", got)
	}
	cancel()
	<-done
}
