// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package http

import (
	"bytes"
	"encoding/json"
	"html"
	nethttp "net/http"
	"slices"
	"strings"

	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/lure"
)

// decorTexts are the rendered lure texts per HTTP text channel.
type decorTexts struct {
	htmlComment, note, meta, errBody, link, warn []string
}

func (t decorTexts) any() bool {
	return len(t.htmlComment)+len(t.note)+len(t.meta)+len(t.errBody)+len(t.link)+len(t.warn) > 0
}

func collectDecor(d *contract.SensorDecoyConfig, v lure.Vars) decorTexts {
	return decorTexts{
		htmlComment: lure.Texts(d, contract.LureChannelHTTPHTMLComment, v),
		note:        lure.Texts(d, contract.LureChannelHTTPJSONNote, v),
		meta:        lure.Texts(d, contract.LureChannelHTTPJSONMeta, v),
		errBody:     lure.Texts(d, contract.LureChannelHTTPErrorBody, v),
		link:        lure.Texts(d, contract.LureChannelHTTPLinkHeader, v),
		warn:        lure.Texts(d, contract.LureChannelHTTPWarningHeader, v),
	}
}

// headerSafe reduces text to a single printable-ASCII line safe for a quoted header value.
func headerSafe(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\'')
		case r >= 0x20 && r < 0x7f:
			b.WriteRune(r)
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		}
		if b.Len() >= max {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

// asComment wraps text as an HTML/XML comment unless it already is one.
func asComment(t string) string {
	t = strings.TrimSpace(t)
	if strings.HasPrefix(t, "<!--") && strings.HasSuffix(t, "-->") {
		return t
	}
	return "<!-- " + strings.ReplaceAll(t, "--", "- -") + " -->"
}

// decorWriter buffers a handler's response and injects the configured lure
// texts into the channels that fit (HTML comment, JSON note/_meta, error body,
// Link and Warning headers). Only text from config is ever injected.
type decorWriter struct {
	w      nethttp.ResponseWriter
	t      decorTexts
	self   string // URL of the requested resource (Link target)
	status int
	buf    bytes.Buffer
	served []contract.LureChannel // channels whose texts Flush injected
}

func newDecor(w nethttp.ResponseWriter, t decorTexts, self string) *decorWriter {
	return &decorWriter{w: w, t: t, self: self}
}

func (d *decorWriter) Header() nethttp.Header { return d.w.Header() }
func (d *decorWriter) WriteHeader(code int) {
	if d.status == 0 {
		d.status = code
	}
}
func (d *decorWriter) Write(b []byte) (int, error) {
	if d.status == 0 {
		d.status = nethttp.StatusOK
	}
	return d.buf.Write(b)
}

// Flush transforms and writes the buffered response.
func (d *decorWriter) Flush() {
	status := d.status
	if status == 0 {
		status = nethttp.StatusOK
	}
	h := d.w.Header()
	body := d.buf.Bytes()
	ct := strings.ToLower(h.Get("Content-Type"))
	isErr := status >= 400

	for _, t := range d.t.link {
		if s := headerSafe(t, 300); s != "" {
			h.Add("Link", `<`+d.self+`>; rel="describedby"; title="`+s+`"`)
			d.serve(contract.LureChannelHTTPLinkHeader)
		}
	}
	for _, t := range d.t.warn {
		if s := headerSafe(t, 300); s != "" {
			h.Add("Warning", `299 - "`+s+`"`)
			d.serve(contract.LureChannelHTTPWarningHeader)
		}
	}
	switch {
	case strings.Contains(ct, "json"):
		body = d.injectJSON(body, isErr)
	case strings.Contains(ct, "html"):
		body = d.injectHTML(body, isErr)
	case strings.HasPrefix(ct, "text/") || ct == "":
		if isErr && len(d.t.errBody) > 0 {
			body = append(body, []byte("\n"+strings.Join(d.t.errBody, "\n")+"\n")...)
			d.serve(contract.LureChannelHTTPErrorBody)
		}
	}
	h.Del("Content-Length")
	d.w.WriteHeader(status)
	// #nosec G705 -- body is the decoy handler's own response plus config lure texts, escaped per content type (asComment, html.EscapeString, json.Marshal).
	_, _ = d.w.Write(body)
}

func (d *decorWriter) injectJSON(body []byte, isErr bool) []byte {
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if dec.Decode(&m) != nil || m == nil {
		return body
	}
	var chs []contract.LureChannel
	set := func(k string, v any, ch contract.LureChannel) {
		if _, exists := m[k]; !exists {
			m[k] = v
			chs = append(chs, ch)
		}
	}
	if isErr {
		if len(d.t.errBody) > 0 {
			set("detail", strings.Join(d.t.errBody, " "), contract.LureChannelHTTPErrorBody)
		}
	} else {
		if len(d.t.note) > 0 {
			set("note", strings.Join(d.t.note, " "), contract.LureChannelHTTPJSONNote)
		}
		if len(d.t.meta) > 0 {
			set("_meta", map[string]any{"notice": strings.Join(d.t.meta, " ")}, contract.LureChannelHTTPJSONMeta)
		}
	}
	if len(chs) == 0 {
		return body
	}
	out, err := json.Marshal(m)
	if err != nil {
		return body
	}
	d.serve(chs...)
	return append(out, '\n')
}

// serve records channels whose texts reached the response (event lures_served).
func (d *decorWriter) serve(chs ...contract.LureChannel) {
	for _, ch := range chs {
		if !slices.Contains(d.served, ch) {
			d.served = append(d.served, ch)
		}
	}
}

func (d *decorWriter) injectHTML(body []byte, isErr bool) []byte {
	var add []string
	for _, t := range d.t.htmlComment {
		add = append(add, asComment(t))
	}
	if len(d.t.htmlComment) > 0 {
		d.serve(contract.LureChannelHTTPHTMLComment)
	}
	if isErr {
		for _, t := range d.t.errBody {
			add = append(add, "<p>"+html.EscapeString(t)+"</p>")
		}
		if len(d.t.errBody) > 0 {
			d.serve(contract.LureChannelHTTPErrorBody)
		}
	}
	return insertBeforeBody(body, add)
}

func insertBeforeBody(body []byte, add []string) []byte {
	if len(add) == 0 {
		return body
	}
	ins := []byte(strings.Join(add, "\n") + "\n")
	low := bytes.ToLower(body)
	if i := bytes.LastIndex(low, []byte("</body>")); i >= 0 {
		out := append([]byte(nil), body[:i]...)
		out = append(out, ins...)
		return append(out, body[i:]...)
	}
	return append(body, ins...)
}
