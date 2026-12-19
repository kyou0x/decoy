// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package aws

import (
	"io"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/decoy/sensors/internal/bait"
	"github.com/decoy/sensors/internal/canary"
	"github.com/decoy/sensors/internal/contract"
)

func call(d *contract.SensorDecoyConfig, method, url, target, body string, sig canary.SigV4) string {
	r := httptest.NewRequest(method, url, strings.NewReader(body))
	if target != "" {
		r.Header.Set("X-Amz-Target", target)
	}
	if strings.HasPrefix(body, "Action=") {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	w := httptest.NewRecorder()
	HandleWith(w, r, []byte(body), d, sig, Lures{})
	b, _ := io.ReadAll(w.Result().Body)
	// Request ids are time-based; everything else must be a pure function of the profile.
	return regexp.MustCompile(`[0-9A-F]{16}</RequestId>`).ReplaceAllString(string(b), "</RequestId>")
}

func responses(d *contract.SensorDecoyConfig) map[string]string {
	return map[string]string{
		"sts":     call(d, "POST", "http://sts.example.com/", "", "Action=GetCallerIdentity", canary.SigV4{Service: "sts"}),
		"buckets": call(d, "GET", "http://s3.example.com/", "", "", canary.SigV4{Service: "s3"}),
		"object":  call(d, "GET", "http://s3.example.com/b/config/app.env", "", "", canary.SigV4{Service: "s3"}),
		"secret":  call(d, "POST", "http://secretsmanager.example.com/", "secretsmanager.GetSecretValue", "{}", canary.SigV4{Service: "secretsmanager"}),
		"list":    call(d, "POST", "http://secretsmanager.example.com/", "secretsmanager.ListSecrets", "{}", canary.SigV4{Service: "secretsmanager"}),
	}
}

func TestAWSBaitPerSeed(t *testing.T) {
	t.Setenv("DECOY_DECOY_DOMAIN", "example.com")
	t.Setenv("DECOY_DECOY_INTERNAL_DOMAIN", "corp.example.internal")
	da := &contract.SensorDecoyConfig{CanaryID: "aws-a", Type: contract.DecoyTypeAWSCredentials, BaitSeed: "seed-a"}
	db := &contract.SensorDecoyConfig{CanaryID: "aws-b", Type: contract.DecoyTypeAWSCredentials, BaitSeed: "seed-b"}
	a, a2, b := responses(da), responses(da), responses(db)
	pa := bait.For(da)
	for k := range a {
		if a[k] != a2[k] {
			t.Errorf("%s: unstable for one seed", k)
		}
		if a[k] == b[k] {
			t.Errorf("%s: same response for two seeds:\n%s", k, a[k])
		}
		if strings.Contains(strings.ToLower(a[k]), "tessiva") {
			t.Errorf("%s: demo literal served:\n%s", k, a[k])
		}
	}
	if !strings.Contains(a["sts"], "<Account>"+pa.AccountID+"</Account>") {
		t.Fatal(a["sts"])
	}
	for _, bk := range pa.Buckets {
		if !strings.Contains(a["buckets"], "<Name>"+bk+"</Name>") {
			t.Fatalf("bucket %s missing:\n%s", bk, a["buckets"])
		}
	}
	if !strings.Contains(a["object"], "DB_HOST="+pa.DBPrimary+".corp.example.internal") || !strings.Contains(a["secret"], pa.DBPassword) {
		t.Fatalf("%s\n%s", a["object"], a["secret"])
	}

	// The account_id setting still wins over the derived account.
	da.Settings = map[string]any{"account_id": "123456789012"}
	if got := responses(da)["sts"]; !strings.Contains(got, "<Account>123456789012</Account>") {
		t.Fatal(got)
	}
}
