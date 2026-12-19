// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package aws

import (
	"io"
	nethttp "net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/decoy/sensors/internal/canary"
	"github.com/decoy/sensors/internal/contract"
)

func TestS3ListEscapesBucketFromPath(t *testing.T) {
	// A bucket name has no slash, so the payload must not contain one either.
	r := httptest.NewRequest(nethttp.MethodGet, "http://trap.example.com/%3Cscript%3Ealert(1)", nil)
	w := httptest.NewRecorder()
	res := HandleWith(w, r, nil, &contract.SensorDecoyConfig{}, canary.SigV4{Service: "s3"}, Lures{})
	if res.Operation != "ListObjectsV2" {
		t.Fatalf("operation = %q, want ListObjectsV2", res.Operation)
	}
	body, _ := io.ReadAll(w.Result().Body)
	if strings.Contains(string(body), "<script>") {
		t.Fatalf("bucket name reflected unescaped:\n%s", body)
	}
	if !strings.Contains(string(body), "<Name>&lt;script&gt;") {
		t.Fatalf("bucket name should be XML-escaped:\n%s", body)
	}
	if got := w.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
}
