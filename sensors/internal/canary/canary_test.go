// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package canary

import "testing"

func TestFromPath(t *testing.T) {
	for _, c := range []struct{ p, kind, id string }{
		{"/c/abc123/x/y", "c", "abc123"}, {"/mcp/zz9", "mcp", "zz9"}, {"/c/", "", ""}, {"/other/abc", "", ""},
	} {
		k, id := FromPath(c.p)
		if k != c.kind || id != c.id {
			t.Errorf("%s: got %q %q", c.p, k, id)
		}
	}
}

func TestFromHost(t *testing.T) {
	if got := FromHost("Abc123.trap.localhost:8080"); got != "abc123" {
		t.Fatal(got)
	}
}

func TestParseSigV4(t *testing.T) {
	h := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20240901/us-east-1/sts/aws4_request, SignedHeaders=host, Signature=deadbeef"
	s, ok := ParseSigV4(h)
	if !ok || s.AccessKeyID != "AKIAIOSFODNN7EXAMPLE" || s.Region != "us-east-1" || s.Service != "sts" {
		t.Fatalf("%+v %v", s, ok)
	}
	if _, ok := ParseSigV4("Bearer x"); ok {
		t.Fatal("bearer parsed as sigv4")
	}
}

func TestFindInstruction(t *testing.T) {
	if got := FindInstruction([]string{"tok-1"}, "", "nothing", "a tok-1 b"); got != "tok-1" {
		t.Fatal(got)
	}
	if got := FindInstruction([]string{"tok-1"}, "", "nothing"); got != "" {
		t.Fatal(got)
	}
	if got := FindInstruction(nil, "hdr-val"); got != "hdr-val" {
		t.Fatal(got)
	}
}

func TestBearer(t *testing.T) {
	if BearerToken("Bearer ds_abc") != "ds_abc" || BearerToken("Basic x") != "" {
		t.Fatal("bearer")
	}
}
