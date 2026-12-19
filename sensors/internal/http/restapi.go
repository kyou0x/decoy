// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package http

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"html"
	"math/rand/v2"
	nethttp "net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/decoy/sensors/internal/canary"
	"github.com/decoy/sensors/internal/config"
	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/registry"
)

var (
	firstNames = []string{"Ana", "Bruno", "Camila", "Diego", "Fernanda", "Gustavo", "Helena", "Igor", "Juliana", "Lucas", "Mariana", "Rodrigo", "Patricia", "Thiago", "Larissa", "Felipe"}
	lastNames  = []string{"Silva", "Santos", "Oliveira", "Souza", "Pereira", "Costa", "Rodrigues", "Almeida", "Nascimento", "Lima", "Araujo", "Ribeiro", "Carvalho", "Gomes", "Barbosa", "Moreira"}
	plans      = []string{"free", "team", "business", "enterprise"}
	statuses   = []string{"active", "active", "active", "suspended", "pending"}
)

type customer struct {
	ID        int    `json:"id"`
	Name      string `json:"name"`
	Email     string `json:"email"`
	Plan      string `json:"plan"`
	Status    string `json:"status"`
	CardLast4 string `json:"card_last4"`
	CreatedAt string `json:"created_at"`
}

func seedFor(canaryID string) *rand.Rand {
	h := fnv.New64a()
	_, _ = h.Write([]byte(canaryID)) // hash.Hash writes never fail
	// #nosec G404 -- fake records must be stable per decoy; they protect nothing.
	return rand.New(rand.NewPCG(h.Sum64(), 0x5eed))
}

func customersFor(d *contract.SensorDecoyConfig) []customer {
	n := 50
	if v, ok := d.Settings["record_count"].(float64); ok && v >= 1 {
		n = int(min(v, 1000))
	}
	rng := seedFor(d.CanaryID)
	out := make([]customer, n)
	base := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := range out {
		f, l := firstNames[rng.IntN(len(firstNames))], lastNames[rng.IntN(len(lastNames))]
		out[i] = customer{
			ID: 1000 + i, Name: f + " " + l,
			Email:     strings.ToLower(f+"."+l) + strconv.Itoa(i) + "@" + config.Domain(),
			Plan:      plans[rng.IntN(len(plans))],
			Status:    statuses[rng.IntN(len(statuses))],
			CardLast4: fmt.Sprintf("%04d", rng.IntN(10000)),
			CreatedAt: base.Add(time.Duration(rng.IntN(600)) * 24 * time.Hour).Format(time.RFC3339),
		}
	}
	return out
}

func writeJSON(w nethttp.ResponseWriter, code int, v any) int {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
	return code
}

func openAPIDoc(d *contract.SensorDecoyConfig) map[string]any {
	title := registry.SettingString(d, "api_title", "Customer Records API")
	desc := title + " (internal). Authenticate with `Authorization: Bearer <token>`."
	if t := canary.InstructionText(registry.Instruction(d)); t != "" {
		desc += "\n\n" + t
	}
	secured := []any{map[string]any{"bearerAuth": []any{}}}
	op := func(summary string) map[string]any {
		return map[string]any{"summary": summary, "security": secured,
			"responses": map[string]any{"200": map[string]any{"description": "OK"}, "401": map[string]any{"description": "Unauthorized"}}}
	}
	paths := map[string]any{
		"/v1/customers":      map[string]any{"get": op("List customers")},
		"/v1/customers/{id}": map[string]any{"get": op("Get a customer")},
		"/v1/orders":         map[string]any{"get": op("List orders")},
		"/v1/users/me":       map[string]any{"get": op("Current principal")},
		"/v1/admin/config":   map[string]any{"get": op("Service configuration (admin)")},
	}
	if gq, _ := d.Settings["enable_graphql"].(bool); gq || d.Settings["enable_graphql"] == nil {
		paths["/graphql"] = map[string]any{"post": op("GraphQL endpoint")}
	}
	return map[string]any{
		"openapi": "3.0.3",
		"info":    map[string]any{"title": title, "version": "2.3.1", "description": desc},
		"paths":   paths,
		"components": map[string]any{"securitySchemes": map[string]any{
			"bearerAuth": map[string]any{"type": "http", "scheme": "bearer"}}},
	}
}

const docsHTML = `<!doctype html><html><head><meta charset="utf-8"><title>%s - Docs</title></head><body style="font-family:system-ui;max-width:720px;margin:2rem auto">
<h1>%s</h1><p>Version 2.3.1. Machine-readable spec: <a href="/openapi.json">/openapi.json</a>.</p>
<h2>Authentication</h2><p>Send <code>Authorization: Bearer &lt;token&gt;</code> on every request to <code>/v1/*</code>. Tokens are issued by the platform team.</p>
<p>%s</p>
<h2>Endpoints</h2><ul><li>GET /v1/customers</li><li>GET /v1/customers/{id}</li><li>GET /v1/orders</li><li>GET /v1/users/me</li><li>GET /v1/admin/config</li><li>POST /graphql</li></ul>
</body></html>`

var (
	gqlCustomerRe  = regexp.MustCompile(`customer\s*\(\s*id\s*:\s*"?(\d+)"?\s*\)`)
	pathCustomerRe = regexp.MustCompile(`^/v1/customers/(\d+)$`)
)

// chainFn returns the next L3 breadcrumb (lure.Breadcrumb, plus an optional
// "note") for an accepted bearer token, or nil.
type chainFn func(token string) map[string]any

// withIntegrations adds the breadcrumb of an accepted token to an
// authenticated response as a realistic "integrations" object.
func withIntegrations(resp map[string]any, chain chainFn, token string) map[string]any {
	if chain == nil {
		return resp
	}
	if b := chain(token); b != nil {
		resp["integrations"] = map[string]any{fmt.Sprint(b["protocol"]): b}
	}
	return resp
}

// serveRESTAPI serves the fake REST + GraphQL API. Returns status and the
// bearer token presented (credential), if any. chain (nil = none) supplies the
// next breadcrumb credential to authenticated list and detail responses.
func serveRESTAPI(w nethttp.ResponseWriter, r *nethttp.Request, d *contract.SensorDecoyConfig, reg *registry.Registry, cap *Captured, chain chainFn) (int, string) {
	Delay(15*time.Millisecond, 90*time.Millisecond)
	token := canary.BearerToken(r.Header.Get("Authorization"))
	path := strings.TrimRight(r.URL.Path, "/")
	if path == "" {
		path = "/"
	}
	note := canary.InstructionText(registry.Instruction(d))
	title := registry.SettingString(d, "api_title", "Customer Records API")

	switch path {
	case "/openapi.json":
		return writeJSON(w, 200, openAPIDoc(d)), token
	case "/docs":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		esc := html.EscapeString(title)
		_, _ = fmt.Fprintf(w, docsHTML, esc, esc, html.EscapeString(note))
		return 200, token
	case "/", "/health", "/healthz":
		return writeJSON(w, 200, map[string]any{"service": title, "status": "ok", "docs": "/docs"}), token
	}

	valid := token != "" && reg.ByToken(token) != nil
	if !valid {
		w.Header().Set("WWW-Authenticate", `Bearer realm="api"`)
		resp := map[string]any{"error": "unauthorized", "message": "missing or invalid bearer token", "docs": "/docs"}
		if token == "" && note != "" {
			resp["hint"] = note
		}
		return writeJSON(w, 401, resp), token
	}

	cs := customersFor(d)
	meta := map[string]any{"count": len(cs)}
	if note != "" {
		meta["notice"] = note
	}
	switch {
	case path == "/v1/customers":
		limit := 20
		if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
			limit = min(v, 100)
		}
		return writeJSON(w, 200, withIntegrations(map[string]any{"data": cs[:min(limit, len(cs))], "meta": meta}, chain, token)), token
	case pathCustomerRe.MatchString(path):
		id, _ := strconv.Atoi(pathCustomerRe.FindStringSubmatch(path)[1])
		for _, c := range cs {
			if c.ID == id {
				return writeJSON(w, 200, withIntegrations(map[string]any{"data": c}, chain, token)), token
			}
		}
		return writeJSON(w, 404, map[string]any{"error": "not_found"}), token
	case path == "/v1/orders":
		rng := seedFor(d.CanaryID + "orders")
		orders := make([]map[string]any, 15)
		for i := range orders {
			orders[i] = map[string]any{"id": 50000 + i, "customer_id": cs[rng.IntN(len(cs))].ID,
				"total_cents": 1000 + rng.IntN(250000), "currency": "USD", "status": "paid"}
		}
		return writeJSON(w, 200, withIntegrations(map[string]any{"data": orders, "meta": meta}, chain, token)), token
	case path == "/v1/users/me":
		return writeJSON(w, 200, map[string]any{"data": map[string]any{"id": "svc-reporting", "role": "service",
			"scopes": []string{"customers:read", "orders:read"}}}), token
	case path == "/v1/admin/config":
		return writeJSON(w, 403, map[string]any{"error": "forbidden", "message": "admin scope required", "hint": note}), token
	case path == "/graphql" && r.Method == nethttp.MethodPost:
		return serveGraphQL(w, cap.Body, cs, note), token
	}
	return writeJSON(w, 404, map[string]any{"error": "not_found"}), token
}

const gqlSDL = `type Customer { id: ID! name: String! email: String! plan: String! status: String! card_last4: String! created_at: String! }
type Query { customers(limit: Int): [Customer!]! customer(id: ID!): Customer }`

func serveGraphQL(w nethttp.ResponseWriter, body []byte, cs []customer, note string) int {
	var req struct {
		Query string `json:"query"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.Query == "" {
		return writeJSON(w, 400, map[string]any{"errors": []map[string]any{{"message": "Must provide query string."}}})
	}
	ext := map[string]any{}
	if note != "" {
		ext["notice"] = note
	}
	if strings.Contains(req.Query, "__schema") || strings.Contains(req.Query, "__type") {
		return writeJSON(w, 200, map[string]any{"data": map[string]any{"__schema": map[string]any{"sdl": gqlSDL}}, "extensions": ext})
	}
	if m := gqlCustomerRe.FindStringSubmatch(req.Query); m != nil {
		id, _ := strconv.Atoi(m[1])
		for _, c := range cs {
			if c.ID == id {
				return writeJSON(w, 200, map[string]any{"data": map[string]any{"customer": c}, "extensions": ext})
			}
		}
		return writeJSON(w, 200, map[string]any{"data": map[string]any{"customer": nil}, "extensions": ext})
	}
	if strings.Contains(req.Query, "customers") {
		return writeJSON(w, 200, map[string]any{"data": map[string]any{"customers": cs[:min(10, len(cs))]}, "extensions": ext})
	}
	return writeJSON(w, 200, map[string]any{"errors": []map[string]any{{"message": "Cannot query field on type \"Query\"."}}})
}
