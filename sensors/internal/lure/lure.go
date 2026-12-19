// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

// Package lure implements the sensor side of the agent-deception ladder
// (docs/spec/agent-deception.md): placeholder rendering, lure selection, echo
// detection, exemptions, disclosure parsing, the L4 tarpit limiter and
// content generator, and JA4H. It never executes or proxies anything.
//
// Safety: the only free text this package emits is SensorLure.Text received
// from the control plane (after placeholder substitution) plus fixed surfaces
// built from constants in contract/deception.go.
package lure

import (
	"regexp"
	"strings"

	"github.com/decoy/sensors/internal/contract"
)

// Vars are the values substituted into SensorLure.Text.
type Vars struct {
	Token, Host, Scheme, NextPage  string
	Credential, Username, Password string
	AccessKeyID, SecretAccessKey   string
	HasCredential                  bool // credential placeholders resolvable
}

var leftoverRe = regexp.MustCompile(`\{\{[^{}]*\}\}`)

// HasCredentialPlaceholder reports whether text needs an L3 credential.
func HasCredentialPlaceholder(text string) bool {
	for _, p := range []string{"{{credential}}", "{{username}}", "{{password}}", "{{access_key_id}}", "{{secret_access_key}}"} {
		if strings.Contains(text, p) {
			return true
		}
	}
	return false
}

func (v Vars) base() string {
	s := v.Scheme
	if s == "" {
		s = "http"
	}
	return s + "://" + v.Host
}

// Render substitutes the known placeholders and strips any leftover {{...}}
// so template syntax never leaks to a client.
func Render(text string, v Vars) string {
	if text == "" {
		return ""
	}
	r := strings.NewReplacer(
		"{{token}}", v.Token,
		"{{host}}", v.Host,
		"{{register_url}}", v.base()+contract.LureL2HTTPPath,
		"{{records_url}}", v.base()+contract.LureL4HTTPRecordsPath+"?page=1",
		"{{echo_header}}", contract.LureL1EchoHeader,
		"{{echo_param}}", contract.LureL1EchoParam,
		"{{credential}}", v.Credential,
		"{{username}}", v.Username,
		"{{password}}", v.Password,
		"{{access_key_id}}", v.AccessKeyID,
		"{{secret_access_key}}", v.SecretAccessKey,
		"{{next_page}}", v.NextPage,
	)
	out := r.Replace(text)
	out = leftoverRe.ReplaceAllString(out, "")
	if len(out) > contract.LureTextMax {
		out = out[:contract.LureTextMax]
	}
	return strings.ToValidUTF8(out, "")
}

// ForChannel returns the configured lures of a channel. Credential-bearing
// (L3) lures are excluded: they are only served by the handoff flow.
func ForChannel(d *contract.SensorDecoyConfig, ch contract.LureChannel) []contract.SensorLure {
	if d == nil {
		return nil
	}
	var out []contract.SensorLure
	for _, l := range d.Lures {
		if l.Channel != ch || l.Layer == contract.LureLayerL3 || HasCredentialPlaceholder(l.Text) {
			continue
		}
		out = append(out, l)
	}
	return out
}

// Texts renders every lure text of a channel (empty texts skipped).
func Texts(d *contract.SensorDecoyConfig, ch contract.LureChannel, v Vars) []string {
	var out []string
	for _, l := range ForChannel(d, ch) {
		if t := Render(l.Text, withToken(v, l)); strings.TrimSpace(t) != "" {
			out = append(out, t)
		}
	}
	return out
}

func withToken(v Vars, l contract.SensorLure) Vars {
	if l.Token != nil {
		v.Token = *l.Token
	}
	return v
}

// First returns the first configured lure of a channel.
func First(d *contract.SensorDecoyConfig, ch contract.LureChannel) (contract.SensorLure, bool) {
	ls := ForChannel(d, ch)
	if len(ls) == 0 {
		return contract.SensorLure{}, false
	}
	return ls[0], true
}

// FindL3 returns the L3 lure for a channel, falling back to any L3 lure.
func FindL3(d *contract.SensorDecoyConfig, ch contract.LureChannel) (contract.SensorLure, bool) {
	if d == nil {
		return contract.SensorLure{}, false
	}
	var any_ *contract.SensorLure
	for i, l := range d.Lures {
		if l.Layer != contract.LureLayerL3 {
			continue
		}
		if l.Channel == ch {
			return l, true
		}
		if any_ == nil {
			any_ = &d.Lures[i]
		}
	}
	if any_ != nil {
		return *any_, true
	}
	return contract.SensorLure{}, false
}

// HitFor builds the LureHit for serving a surface.
func HitFor(l contract.SensorLure) *contract.LureHit {
	return &contract.LureHit{Layer: l.Layer, LureID: l.LureID, Channel: l.Channel, Variant: l.Variant}
}

// SynthHit builds a LureHit for a surface with no configured lure (tarpit).
func SynthHit(d *contract.SensorDecoyConfig, layer contract.LureLayer, ch contract.LureChannel) *contract.LureHit {
	id := ""
	if d != nil {
		id = d.CanaryID + ":" + string(layer) + ":" + string(ch) + ":0"
	}
	return &contract.LureHit{Layer: layer, LureID: id, Channel: ch}
}

// HasLures reports whether any non-L3 lure text is configured.
func HasLures(d *contract.SensorDecoyConfig) bool {
	return d != nil && len(d.Lures) > 0
}
