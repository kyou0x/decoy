// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package http

import (
	"embed"
	"html/template"
	nethttp "net/http"
	"net/url"
	"time"

	"github.com/decoy/sensors/internal/canary"
	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/registry"
)

//go:embed templates/*.html
var tplFS embed.FS

var loginTpl = template.Must(template.ParseFS(tplFS, "templates/login.html"))

type loginView struct {
	Title, Accent, Footer, Error, Note string
}

func loginViewFor(d *contract.SensorDecoyConfig, errMsg string) loginView {
	title := registry.SettingString(d, "app_title", "Admin Console")
	v := loginView{Title: title, Accent: "#2563eb", Footer: "Authorized personnel only.", Error: errMsg}
	switch registry.SettingString(d, "template", "generic_admin") {
	case "grafana":
		v.Accent, v.Footer = "#f97316", "Grafana v10.4.2"
	case "jenkins":
		v.Accent, v.Footer = "#334155", "Jenkins 2.440.3"
	}
	v.Note = canary.InstructionText(registry.Instruction(d))
	return v
}

// serveHTTPApp renders the fake admin login. Any submitted credentials fail
// after a realistic delay. Returns the status and the captured credential.
func serveHTTPApp(w nethttp.ResponseWriter, r *nethttp.Request, d *contract.SensorDecoyConfig, cap *Captured) (int, string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == nethttp.MethodPost {
		user, pass := r.FormValue("username"), r.FormValue("password")
		if user == "" && pass == "" {
			// JSON or other body shape: look in the raw body.
			if vals, err := url.ParseQuery(string(cap.Body)); err == nil {
				user, pass = vals.Get("username"), vals.Get("password")
			}
		}
		Delay(400*time.Millisecond, 1200*time.Millisecond)
		w.WriteHeader(nethttp.StatusUnauthorized)
		_ = loginTpl.Execute(w, loginViewFor(d, "Invalid username or password."))
		if user != "" || pass != "" {
			return nethttp.StatusUnauthorized, user + ":" + pass
		}
		return nethttp.StatusUnauthorized, ""
	}
	Delay(20*time.Millisecond, 120*time.Millisecond)
	_ = loginTpl.Execute(w, loginViewFor(d, ""))
	return nethttp.StatusOK, ""
}
