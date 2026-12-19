// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package lure

import (
	"strings"
	"testing"
	"time"
)

func TestCursorRoundTripAndTamper(t *testing.T) {
	c := EncodeCursor("seed-a", 42)
	if p, ok := DecodeCursor("seed-a", c); !ok || p != 42 {
		t.Fatal(p, ok)
	}
	if _, ok := DecodeCursor("seed-b", c); ok {
		t.Fatal("a cursor from another decoy must not decode")
	}
	forged := b64.EncodeToString([]byte("43." + strings.Repeat("0", 16)))
	for _, bad := range []string{forged, "", "!!", c[:len(c)-2]} {
		if _, ok := DecodeCursor("seed-a", bad); ok {
			t.Fatalf("accepted %q", bad)
		}
	}
}

// throttledAt finds the first time from t0 at which key is throttled.
func throttledAt(t *testing.T, seed, key string, depth int, t0 time.Time) time.Time {
	t.Helper()
	for i := range 2000 {
		at := t0.Add(time.Duration(i) * time.Second)
		if th, _ := Throttled(seed, key, depth, at); th {
			return at
		}
	}
	t.Fatal("never throttled")
	return time.Time{}
}

func TestThrottleWindowsEndAtRetryAfter(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	at := throttledAt(t, "s", "records:7", 7, t0)
	th, retry := Throttled("s", "records:7", 7, at)
	if !th || retry < 1 || retry > 20 {
		t.Fatal(th, retry)
	}
	if again, _ := Throttled("s", "records:7", 7, at); !again {
		t.Fatal("not deterministic")
	}
	if th, _ := Throttled("s", "records:7", 2, at); th {
		t.Fatal("shallow pages are never throttled")
	}
	// Retry-After lands exactly on the next window: the throttle state may change there.
	end := at.Add(time.Duration(retry) * time.Second)
	if end.Unix()%int64(ThrottleSlot/time.Second) != 0 {
		t.Fatalf("Retry-After %d does not reach the window boundary", retry)
	}
	throttled := 0
	for i := range 400 {
		if th, _ := Throttled("s", "records:7", 7, t0.Add(time.Duration(i)*ThrottleSlot)); th {
			throttled++
		}
	}
	if throttled < 60 || throttled > 140 {
		t.Fatalf("about one window in four should throttle, got %d/400", throttled)
	}
}

func TestJobLifecycle(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	id := NewJobID("seed-a", t0)
	created, ok := ParseJob("seed-a", id)
	if !ok || !created.Equal(t0) {
		t.Fatal(id, created, ok)
	}
	if _, ok := ParseJob("seed-b", id); ok {
		t.Fatal("job ids are bound to the decoy seed")
	}
	if _, ok := ParseJob("seed-a", id[:len(id)-1]+"x"); ok {
		t.Fatal("tampered id accepted")
	}
	if st := JobState("seed-a", id, created, t0.Add(5*time.Second)); st.Status != "queued" || st.RetryAfter < 5 || len(st.Log) < 3 {
		t.Fatalf("%+v", st)
	}
	mid := JobState("seed-a", id, created, t0.Add(2*time.Minute))
	if mid.Status != "running" || mid.Progress <= 0 || mid.Progress >= 100 || mid.ETASeconds <= 0 || mid.Parts != 0 {
		t.Fatalf("%+v", mid)
	}
	done := JobState("seed-a", id, created, t0.Add(11*time.Minute))
	if done.Status != "completed" || done.Parts < 20 || done.Parts > 200 || done.RetryAfter != 0 {
		t.Fatalf("%+v", done)
	}
	part := JobPart("seed-a", id, 3, 4096)
	if len(part) != 4096 || !strings.HasPrefix(string(part), "entry_id,") || string(JobPart("seed-a", id, 3, 4096)) != string(part) {
		t.Fatal("job parts must be deterministic and bounded")
	}
	if d := JobDepth(created, t0.Add(60*time.Second), 10); d != 7 {
		t.Fatal(d)
	}
}

func TestToolReferenceIsLongAndStable(t *testing.T) {
	a, b := ToolReference("s", "query_customer_db"), ToolReference("s", "query_customer_db")
	if a != b || len(a) < 1500 || ToolReference("s", "read_vault_secret") == a {
		t.Fatalf("len %d", len(a))
	}
}
