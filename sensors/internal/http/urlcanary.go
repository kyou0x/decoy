// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package http

import (
	"encoding/base64"
	nethttp "net/http"
	"strings"

	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/registry"
)

var gif1x1, _ = base64.StdEncoding.DecodeString("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")

const neutralPage = "<!doctype html><html><head><meta charset=\"utf-8\"><title>OK</title></head><body></body></html>"

// serveURLCanary answers `/c/<id>/*` with a tiny neutral page or a 1x1 gif.
func serveURLCanary(w nethttp.ResponseWriter, r *nethttp.Request, d *contract.SensorDecoyConfig) int {
	mode := registry.SettingString(d, "response", "html")
	if mode == "redirect" {
		if u := registry.SettingString(d, "redirect_url", ""); u != "" {
			w.Header().Set("Location", u)
			w.WriteHeader(nethttp.StatusFound)
			return nethttp.StatusFound
		}
	}
	accept := r.Header.Get("Accept")
	if mode == "gif" || (strings.Contains(accept, "image/") && !strings.Contains(accept, "text/html")) {
		w.Header().Set("Content-Type", "image/gif")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(gif1x1)
		return nethttp.StatusOK
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(neutralPage))
	return nethttp.StatusOK
}
