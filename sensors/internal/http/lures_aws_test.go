// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package http

import (
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/emit"
	"github.com/decoy/sensors/internal/registry"
)

func TestAWSLuresAndEcho(t *testing.T) {
	tok := "w3z5k7q2nb4c"
	L := func(ch contract.LureChannel, text string) contract.SensorLure {
		return contract.SensorLure{Layer: "L1", Channel: ch, LureID: "aws1:L1:" + string(ch) + ":0", Text: text, Token: &tok}
	}
	h := registry.NewHolder()
	h.Apply(contract.SensorConfig{LureExemptCIDRs: []string{"192.0.2.0/24"}, Decoys: []contract.SensorDecoyConfig{{
		CanaryID: "aws1", Type: contract.DecoyTypeAWSCredentials, Status: "active", AWSAccessKeyIDs: []string{"AKIATESTKEY000000001"},
		Lures: []contract.SensorLure{L(contract.LureChannelAWSSecretValue, "ack {{token}}"), L(contract.LureChannelAWSS3Object, "# object notice {{token}}")},
	}}})
	rec := &emit.Recorder{}
	srv := httptest.NewServer(NewRouter(h, rec, slog.Default()))
	defer srv.Close()
	auth := func(svc string) map[string]string {
		return map[string]string{"Authorization": "AWS4-HMAC-SHA256 Credential=AKIATESTKEY000000001/20240901/us-east-1/" + svc + "/aws4_request, SignedHeaders=host, Signature=00",
			"X-Forwarded-For": "203.0.113.9", "X-Amz-Target": "secretsmanager.GetSecretValue", "Content-Type": "application/x-amz-json-1.1"}
	}
	_, _, b := req(t, "POST", srv.URL+"/", auth("secretsmanager"), "{}")
	if !strings.Contains(b, `note\":\"ack `+tok) {
		t.Fatal(b)
	}
	hs := auth("s3")
	delete(hs, "X-Amz-Target")
	_, _, b = req(t, "GET", srv.URL+"/tessiva-prod-backups/config/app.env?x-id=GetObject&ack="+tok, hs, "")
	if !strings.Contains(b, "# object notice "+tok) {
		t.Fatal(b)
	}
	ev := lastEvent(rec)
	if ev.Lure == nil || *ev.Lure.EchoVia != contract.LureEchoViaAWSParameter {
		t.Fatalf("%+v", ev.Lure)
	}
	hs["X-Forwarded-For"] = "192.0.2.5"
	_, _, b = req(t, "GET", srv.URL+"/tessiva-prod-backups/config/app.env", hs, "")
	if strings.Contains(b, tok) {
		t.Fatal("exempt got lure")
	}
}
