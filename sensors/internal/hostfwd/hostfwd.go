// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

// Package hostfwd maps host telemetry of honeynet cells (Falco or Tetragon JSON lines) to
// Decoy events: protocol "host", actions process.exec, file.read and net.flow. Each
// observation is attributed to the cell's attacker through the cell routes of the sensor
// config; observations of containers that belong to no running cell are dropped.
package hostfwd

import (
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/emit"
	"github.com/decoy/sensors/internal/registry"
)

// Observation is one parsed telemetry record, before attribution.
type Observation struct {
	Action contract.Action
	Time   time.Time
	Host   contract.HostDetails
}

// Parser turns one JSON line into an observation (ok=false: not a record we map).
type Parser func(line []byte) (Observation, bool)

// ParserFor returns the parser of a telemetry source ("falco" or "tetragon").
func ParserFor(source string) (Parser, bool) {
	switch strings.ToLower(source) {
	case "falco":
		return ParseFalco, true
	case "tetragon":
		return ParseTetragon, true
	}
	return nil, false
}

func clip(s string) string {
	if len(s) <= contract.HostFieldMax {
		return s
	}
	cut := s[:contract.HostFieldMax]
	return strings.ToValidUTF8(cut, "")
}

func toInt(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(x)
		return n
	}
	return 0
}

func toStr(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return ""
}

// --- Falco (json_output: true) ------------------------------------------------

type falcoLine struct {
	Rule   string         `json:"rule"`
	Time   string         `json:"time"`
	Tags   []string       `json:"tags"`
	Fields map[string]any `json:"output_fields"`
}

var falcoTagActions = map[string]contract.Action{
	"decoy_process_exec": contract.ActionProcessExec,
	"decoy_file_read":    contract.ActionFileRead,
	"decoy_net_flow":     contract.ActionNetFlow,
}

func falcoAction(tags []string, evtType string) (contract.Action, bool) {
	for _, t := range tags {
		if a, ok := falcoTagActions[t]; ok {
			return a, true
		}
	}
	switch evtType {
	case "execve", "execveat":
		return contract.ActionProcessExec, true
	case "open", "openat", "openat2":
		return contract.ActionFileRead, true
	case "connect", "accept", "accept4", "sendto":
		return contract.ActionNetFlow, true
	}
	return "", false
}

// ParseFalco maps one Falco JSON alert (rules in deployments/honeynet/falco).
func ParseFalco(line []byte) (Observation, bool) {
	var in falcoLine
	if err := json.Unmarshal(line, &in); err != nil || in.Fields == nil {
		return Observation{}, false
	}
	f := in.Fields
	action, ok := falcoAction(in.Tags, toStr(f["evt.type"]))
	if !ok {
		return Observation{}, false
	}
	at, err := time.Parse(time.RFC3339Nano, in.Time)
	if err != nil {
		at = time.Now().UTC()
	}
	h := contract.HostDetails{
		Source: "falco", Rule: clip(in.Rule),
		ContainerID: toStr(f["container.id"]), ContainerName: toStr(f["container.name"]),
		PID: toInt(f["proc.pid"]), PPID: toInt(f["proc.ppid"]), User: toStr(f["user.name"]),
		Exe: clip(toStr(f["proc.exepath"])), Cmdline: clip(toStr(f["proc.cmdline"])), Cwd: clip(toStr(f["proc.cwd"])),
	}
	if _, has := f["user.uid"]; has {
		uid := toInt(f["user.uid"])
		h.UID = &uid
	}
	switch action {
	case contract.ActionFileRead:
		h.FilePath = clip(toStr(f["fd.name"]))
		if h.FilePath == "" {
			return Observation{}, false
		}
	case contract.ActionNetFlow:
		h.DstIP, h.DstPort, h.L4 = toStr(f["fd.sip"]), toInt(f["fd.sport"]), toStr(f["fd.l4proto"])
		if h.DstIP == "" {
			return Observation{}, false
		}
	}
	return Observation{Action: action, Time: at, Host: h}, true
}

// --- Tetragon (JSON export) ---------------------------------------------------

type tetragonProcess struct {
	PID       float64 `json:"pid"`
	UID       *int    `json:"uid"`
	Cwd       string  `json:"cwd"`
	Binary    string  `json:"binary"`
	Arguments string  `json:"arguments"`
	Docker    string  `json:"docker"`
}

type tetragonArg struct {
	FileArg *struct {
		Path string `json:"path"`
	} `json:"file_arg"`
	SockArg *struct {
		Protocol string  `json:"protocol"`
		Daddr    string  `json:"daddr"`
		Dport    float64 `json:"dport"`
	} `json:"sock_arg"`
}

type tetragonLine struct {
	Time string `json:"time"`
	Exec *struct {
		Process tetragonProcess  `json:"process"`
		Parent  *tetragonProcess `json:"parent"`
	} `json:"process_exec"`
	Kprobe *struct {
		Process  tetragonProcess  `json:"process"`
		Parent   *tetragonProcess `json:"parent"`
		Function string           `json:"function_name"`
		Policy   string           `json:"policy_name"`
		Args     []tetragonArg    `json:"args"`
	} `json:"process_kprobe"`
}

func tetragonHost(p tetragonProcess, parent *tetragonProcess, rule string) contract.HostDetails {
	h := contract.HostDetails{
		Source: "tetragon", Rule: clip(rule), ContainerID: p.Docker, PID: int(p.PID), UID: p.UID,
		Exe: clip(p.Binary), Cmdline: clip(strings.TrimSpace(p.Binary + " " + p.Arguments)), Cwd: clip(p.Cwd),
	}
	if parent != nil {
		h.PPID = int(parent.PID)
	}
	return h
}

// ParseTetragon maps one Tetragon export record (tracing policy in deployments/honeynet/tetragon).
func ParseTetragon(line []byte) (Observation, bool) {
	var in tetragonLine
	if err := json.Unmarshal(line, &in); err != nil {
		return Observation{}, false
	}
	at, err := time.Parse(time.RFC3339Nano, in.Time)
	if err != nil {
		at = time.Now().UTC()
	}
	switch {
	case in.Exec != nil:
		return Observation{Action: contract.ActionProcessExec, Time: at,
			Host: tetragonHost(in.Exec.Process, in.Exec.Parent, "process_exec")}, true
	case in.Kprobe != nil:
		k := in.Kprobe
		h := tetragonHost(k.Process, k.Parent, k.Policy+"/"+k.Function)
		for _, a := range k.Args {
			if a.FileArg != nil && a.FileArg.Path != "" {
				h.FilePath = clip(a.FileArg.Path)
				return Observation{Action: contract.ActionFileRead, Time: at, Host: h}, true
			}
			if a.SockArg != nil && a.SockArg.Daddr != "" {
				h.DstIP, h.DstPort = a.SockArg.Daddr, int(a.SockArg.Dport)
				h.L4 = strings.ToLower(strings.TrimPrefix(a.SockArg.Protocol, "IPPROTO_"))
				return Observation{Action: contract.ActionNetFlow, Time: at, Host: h}, true
			}
		}
	}
	return Observation{}, false
}

// --- Attribution --------------------------------------------------------------

// ToEvent attributes an observation to its cell. ok=false when the container belongs to no
// running cell of this workspace (the record is dropped).
func ToEvent(o Observation, reg *registry.Registry) (contract.Event, bool) {
	route, role := reg.CellOfContainer(o.Host.ContainerID, o.Host.ContainerName)
	if route == nil || len(route.SrcIPs) == 0 {
		return contract.Event{}, false
	}
	o.Host.Role = role
	ev := emit.New(contract.ProtocolHost, o.Action, contract.EventSource{IP: route.SrcIPs[0]})
	ev.OccurredAt = contract.Timestamp{Time: o.Time.UTC()}
	ev.CellID = contract.StrPtr(route.CellID)
	host := o.Host
	ev.Host = &host
	return ev, true
}

// Limiter caps events per cell per second; telemetry bursts (a fork bomb, a find over /)
// must not flood ingest. Dropped events are counted.
type Limiter struct {
	PerSecond int

	mu      sync.Mutex
	window  int64
	counts  map[string]int
	Dropped int64
}

// Allow reports whether one more event of the cell fits in the current second.
func (l *Limiter) Allow(cellID string, now time.Time) bool {
	if l.PerSecond <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if sec := now.Unix(); sec != l.window || l.counts == nil {
		l.window, l.counts = sec, map[string]int{}
	}
	if l.counts[cellID] >= l.PerSecond {
		l.Dropped++
		return false
	}
	l.counts[cellID]++
	return true
}
