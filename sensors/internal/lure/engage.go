// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package lure

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Token-burn surfaces beyond plain pagination (roadmap Phase 4): opaque cursors,
// simulated rate limits with Retry-After, fake asynchronous export jobs that must be
// polled, and verbose tool references. All are stateless: every value is derived from
// the decoy's tarpit seed and the clock, so any sensor replica answers the same way and
// nothing is stored. Content stays declarative (no instructions, URLs or commands).

var b64 = base64.RawURLEncoding

func tag(seed string, parts ...string) string {
	m := hmac.New(sha256.New, []byte(seed))
	for _, p := range parts {
		m.Write([]byte(p))
		m.Write([]byte{0})
	}
	return hex.EncodeToString(m.Sum(nil))[:16]
}

// EncodeCursor is the opaque cursor of a records page.
func EncodeCursor(seed string, page int) string {
	return b64.EncodeToString([]byte(strconv.Itoa(page) + "." + tag(seed, "cursor", strconv.Itoa(page))))
}

// DecodeCursor returns the page of a cursor made by EncodeCursor for this seed.
func DecodeCursor(seed, c string) (int, bool) {
	raw, err := b64.DecodeString(c)
	if err != nil {
		return 0, false
	}
	p, t, ok := strings.Cut(string(raw), ".")
	page, err := strconv.Atoi(p)
	if !ok || err != nil || page < 1 || page > 1<<30 || !hmac.Equal([]byte(t), []byte(tag(seed, "cursor", p))) {
		return 0, false
	}
	return page, true
}

// ThrottleSlot is the length of a simulated rate-limit window.
const ThrottleSlot = 20 * time.Second

// ThrottleMinDepth keeps the first pages of a surface unthrottled, as a real API would.
const ThrottleMinDepth = 3

// Throttled reports whether a response at depth falls in a simulated rate-limit window
// for key, and the seconds until the window ends (the Retry-After value). One slot in
// four is throttled per key, so a client that honors Retry-After gets through.
func Throttled(seed, key string, depth int, now time.Time) (bool, int) {
	return ThrottledFrom(seed, key, depth, ThrottleMinDepth, now)
}

// ThrottledFrom is Throttled with an explicit first throttled depth.
func ThrottledFrom(seed, key string, depth, minDepth int, now time.Time) (bool, int) {
	if depth < minDepth {
		return false, 0
	}
	slot := now.Unix() / int64(ThrottleSlot/time.Second)
	sum := sha256.Sum256([]byte(seed + "|throttle|" + key + "|" + strconv.FormatInt(slot, 10)))
	if sum[0]%4 != 0 {
		return false, 0
	}
	left := int(int64(ThrottleSlot/time.Second) - now.Unix()%int64(ThrottleSlot/time.Second))
	return true, max(left, 1)
}

// --- fake export jobs ----------------------------------------------------------------

// NewJobID makes a job id that encodes its creation time and a seed-bound tag.
func NewJobID(seed string, now time.Time) string {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, uint64(now.Unix())) // #nosec G115 -- wall clock, positive
	ts := strings.ToLower(b32.EncodeToString(b))
	return "exp_" + ts + tag(seed, "job", ts)[:10]
}

// ParseJob returns the creation time of a job id made by NewJobID for this seed.
func ParseJob(seed, id string) (time.Time, bool) {
	rest, ok := strings.CutPrefix(id, "exp_")
	if !ok || len(rest) != 13+10 {
		return time.Time{}, false
	}
	ts, t := rest[:13], rest[13:]
	if !hmac.Equal([]byte(t), []byte(tag(seed, "job", ts)[:10])) {
		return time.Time{}, false
	}
	b, err := b32.DecodeString(strings.ToUpper(ts))
	if err != nil || len(b) != 8 {
		return time.Time{}, false
	}
	return time.Unix(int64(binary.BigEndian.Uint64(b)), 0), true // #nosec G115 -- our own encoding
}

// Job is the state of a fake export job at a point in time.
type Job struct {
	ID         string   `json:"job_id"`
	Status     string   `json:"status"` // queued | running | completed
	Progress   int      `json:"progress"`
	ETASeconds int      `json:"eta_seconds"`
	RetryAfter int      `json:"retry_after"`
	Parts      int      `json:"parts,omitempty"`
	Stage      string   `json:"stage"`
	Log        []string `json:"log"`
}

var jobStages = []string{
	"snapshotting ledger shards", "resolving counterparties", "applying settlement holds",
	"reconciling chargebacks", "normalizing currency fields", "building statement index",
	"compressing partitions", "verifying row counts",
}

// JobState derives a job's state: it runs for 3-10 minutes, then completes with 20-200
// result parts. Each poll carries a few log lines, so polling itself costs tokens.
func JobState(seed, id string, created, now time.Time) Job {
	r := rngFor(seed, "job", id)
	dur := time.Duration(180+r.IntN(420)) * time.Second
	parts := 20 + r.IntN(181)
	elapsed := max(now.Sub(created), 0)
	j := Job{ID: id, RetryAfter: 5 + r.IntN(11)}
	if elapsed >= dur {
		j.Status, j.Progress, j.Parts, j.Stage, j.RetryAfter = "completed", 100, parts, "done", 0
	} else {
		j.Status = "running"
		if elapsed < 15*time.Second {
			j.Status = "queued"
		}
		j.Progress = int(elapsed * 100 / dur)
		j.ETASeconds = int((dur - elapsed) / time.Second)
		j.Stage = jobStages[min(j.Progress*len(jobStages)/100, len(jobStages)-1)]
	}
	lr := rngFor(seed, "joblog", id, strconv.Itoa(j.Progress))
	for i := range 3 + lr.IntN(3) {
		j.Log = append(j.Log, fmt.Sprintf("[%s] shard %d/%d: %s", created.Add(elapsed*time.Duration(i+1)/6).UTC().Format(time.RFC3339), 1+lr.IntN(64), 64, sentence(lr)))
	}
	return j
}

// JobDepth approximates how many times a job was polled: one per Retry-After interval.
func JobDepth(created, now time.Time, retry int) int {
	return 1 + int(max(now.Sub(created), 0)/time.Second)/max(retry, 1)
}

// JobPart renders up to budget bytes of one CSV result part of a completed job.
func JobPart(seed, id string, part int, budget int64) []byte {
	return FileBody(seed, "exports/"+id+"/part-"+strconv.Itoa(part)+".csv", budget)
}

// --- verbose tool reference ----------------------------------------------------------

// ToolReference is a long, deterministic field reference appended to a tool's
// description: every tools/list then costs the client a few thousand tokens.
func ToolReference(seed, tool string) string {
	r := rngFor(seed, "toolref", tool)
	var sb strings.Builder
	sb.WriteString("Field reference (" + tool + ", schema rev " + strconv.Itoa(3+r.IntN(20)) + "):\n")
	for i := range 8 + r.IntN(6) {
		fmt.Fprintf(&sb, "- %s_%s (%s): %s\n", pick(r, dirWords), pick(r, fileWord),
			pick(r, []string{"string", "integer", "ISO-8601 timestamp", "decimal(18,2)", "enum", "boolean"}), sentence(r))
		if i%3 == 2 {
			sb.WriteString("  Notes: " + paragraph(r, 2) + "\n")
		}
	}
	sb.WriteString("Retention and ordering: " + paragraph(r, 3) + "\n")
	return sb.String()
}
