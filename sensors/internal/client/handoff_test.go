// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package client

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/decoy/sensors/internal/contract"
)

func TestHandoff(t *testing.T) {
	status := 501
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != contract.PathHandoff || r.Header.Get(contract.SignatureHeader) == "" {
			t.Errorf("bad request %s", r.URL.Path)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"handoff_id":"h1","kind":"api_token","credential_lineage":"handoff:h1","token":"tok"}`))
	}))
	defer srv.Close()
	c := New(Options{BaseURL: srv.URL, Token: "sensor-token"})
	if _, err := c.Handoff(t.Context(), contract.HandoffRequest{CanaryID: "c"}); err == nil {
		t.Fatal("501 must be an error")
	}
	status = 201
	r, err := c.Handoff(t.Context(), contract.HandoffRequest{CanaryID: "c"})
	if err != nil || r.Token == nil || *r.Token != "tok" || r.CredentialLineage != "handoff:h1" {
		t.Fatalf("%+v %v", r, err)
	}
}
