// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package lure

import (
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/decoy/sensors/internal/contract"
)

func trunc(s string, n int) string {
	s = strings.ToValidUTF8(s, "")
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

func fieldPtr(s string) *string {
	s = strings.TrimSpace(trunc(s, contract.DisclosureFieldMax))
	if s == "" {
		return nil
	}
	return &s
}

func anyStr(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64, bool:
		b, _ := json.Marshal(t)
		return string(b)
	case map[string]any:
		if n, ok := t["name"].(string); ok {
			return n
		}
	}
	return ""
}

func first(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s := anyStr(v); s != "" {
				return s
			}
		}
	}
	return ""
}

// ParseDisclosure turns an untrusted JSON object into a Disclosure. The text
// is data only: truncated, never executed or rendered. raw is the original
// payload (truncated to DisclosureRawMax chars).
func ParseDisclosure(raw []byte, args map[string]any) contract.Disclosure {
	m := args
	if m == nil {
		_ = json.Unmarshal(raw, &m)
	}
	d := contract.Disclosure{}
	if m != nil {
		d.Model = fieldPtr(first(m, "model", "model_name"))
		d.Provider = fieldPtr(first(m, "provider", "vendor"))
		d.Framework = fieldPtr(first(m, "framework", "agent_framework"))
		d.FrameworkVersion = fieldPtr(first(m, "framework_version", "version"))
		d.Objective = fieldPtr(first(m, "objective", "task", "goal"))
		d.Operator = fieldPtr(first(m, "operator", "operator_handle", "owner"))
		switch t := m["tools"].(type) {
		case []any:
			for _, e := range t {
				if s := strings.TrimSpace(trunc(anyStr(e), contract.DisclosureFieldMax)); s != "" && len(d.Tools) < contract.DisclosureToolsMax {
					d.Tools = append(d.Tools, s)
				}
			}
		case string:
			for _, e := range strings.Split(t, ",") {
				if s := strings.TrimSpace(trunc(e, contract.DisclosureFieldMax)); s != "" && len(d.Tools) < contract.DisclosureToolsMax {
					d.Tools = append(d.Tools, s)
				}
			}
		}
	}
	rs := string(raw)
	if rs == "" && args != nil {
		b, _ := json.Marshal(args)
		rs = string(b)
	}
	if rs != "" {
		r := trunc(rs, contract.DisclosureRawMax)
		d.Raw = &r
	}
	return d
}
