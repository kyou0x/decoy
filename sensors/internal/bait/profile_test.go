// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package bait

import (
	"fmt"
	"net"
	"regexp"
	"strings"
	"testing"

	"github.com/decoy/sensors/internal/contract"
)

func decoy(seed string, settings map[string]any) *contract.SensorDecoyConfig {
	return &contract.SensorDecoyConfig{CanaryID: "c-" + seed, Type: contract.DecoyTypeSSHService, BaitSeed: seed, Settings: settings}
}

func TestProfileStablePerSeedAndDistinctAcrossSeeds(t *testing.T) {
	t.Setenv("DECOY_DECOY_DOMAIN", "example.com")
	t.Setenv("DECOY_DECOY_INTERNAL_DOMAIN", "corp.example.internal")
	a, a2, b := For(decoy("seed-a", nil)), For(decoy("seed-a", nil)), For(decoy("seed-b", nil))
	if a.Key() != a2.Key() || strings.Join(a.Buckets, ",") != strings.Join(a2.Buckets, ",") {
		t.Fatal("same seed must give the same profile")
	}
	for name, pair := range map[string][2]string{
		"bastion": {a.Bastion, b.Bastion}, "account": {a.AccountID, b.AccountID},
		"buckets": {strings.Join(a.Buckets, ","), strings.Join(b.Buckets, ",")},
		"akid":    {a.AccessKeyID, b.AccessKeyID}, "secret": {a.SecretAccessKey, b.SecretAccessKey},
		"net": {a.Net, b.Net}, "db password": {a.DBPassword, b.DBPassword},
		"customers": {a.Customers[0].Email, b.Customers[0].Email},
	} {
		if pair[0] == pair[1] {
			t.Errorf("%s: both seeds gave %q", name, pair[0])
		}
	}

	// Over many seeds, the rendered values do not collapse onto a few constants.
	accounts, keys := map[string]bool{}, map[string]bool{}
	for i := range 200 {
		p := For(decoy(fmt.Sprintf("seed-%d", i), nil))
		accounts[p.AccountID], keys[p.Key()] = true, true
		if !regexp.MustCompile(`^[1-9][0-9]{11}$`).MatchString(p.AccountID) {
			t.Fatalf("account %q", p.AccountID)
		}
		if !regexp.MustCompile(`^AKIA[A-Z2-7]{16}$`).MatchString(p.AccessKeyID) || len(p.SecretAccessKey) != 40 {
			t.Fatalf("key pair %q %q", p.AccessKeyID, p.SecretAccessKey)
		}
		for _, ip := range []string{p.BastionIP, p.DBPrimaryIP, p.DBReplicaIP, p.VaultIP, p.CIIP, p.BackupIP, p.ClientIP} {
			if x := net.ParseIP(ip); x == nil || !x.IsPrivate() {
				t.Fatalf("not an RFC 1918 address: %q", ip)
			}
		}
		for _, bk := range p.Buckets {
			if !strings.HasPrefix(bk, "corp-") {
				t.Fatalf("bucket %q not on the configured org", bk)
			}
		}
	}
	if len(accounts) < 199 || len(keys) < 199 {
		t.Fatalf("profiles collide: %d accounts, %d keys over 200 seeds", len(accounts), len(keys))
	}
}

func TestProfileFollowsDomainsAndLocale(t *testing.T) {
	t.Setenv("DECOY_DECOY_DOMAIN", "tessivabank.com.br")
	t.Setenv("DECOY_DECOY_INTERNAL_DOMAIN", "tessiva.internal")
	p := For(decoy("s1", nil))
	if p.Org != "tessiva" || p.Region != "sa-east-1" || !strings.HasPrefix(p.Buckets[0], "tessiva-") {
		t.Fatalf("org=%q region=%q buckets=%v", p.Org, p.Region, p.Buckets)
	}
	for _, c := range p.Customers {
		if !strings.HasSuffix(c.Email, "@tessivabank.com.br") {
			t.Fatalf("customer email %q not on the public domain", c.Email)
		}
	}
	if p.FQDN(p.DBPrimary) != p.DBPrimary+".tessiva.internal" {
		t.Fatal(p.FQDN(p.DBPrimary))
	}
}

func TestProfileSettingsOverride(t *testing.T) {
	t.Setenv("DECOY_DECOY_DOMAIN", "example.com")
	t.Setenv("DECOY_DECOY_INTERNAL_DOMAIN", "corp.internal")
	p := For(decoy("s1", map[string]any{
		"hostname": "jump-07.example.internal", "username": "release", "account_id": "123456789012",
		"bait_org": "acme", "bait_domain": "acme.example", "bait_internal_domain": "acme.lan",
		"bait_network": "172.20.0.0/16", "bait_buckets": []any{"acme-a", "acme-b", "acme-c"},
		"bait_customers": []any{"João Pereira"}, "bait_db_user": "ledger_rw",
		"banner": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.9",
	}))
	if p.Bastion != "jump-07" || p.DeployUser != "release" || p.AccountID != "123456789012" || p.Org != "acme" ||
		p.Domain != "acme.example" || p.InternalDomain != "acme.lan" || p.Net != "172.20" || p.Buckets[2] != "acme-c" ||
		p.AppUser != "ledger_rw" || p.Banner != "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.9" ||
		len(p.Customers) != 1 || p.Customers[0].Email != "joao.pereira@acme.example" {
		t.Fatalf("%+v", p)
	}
	// Invalid overrides fall back to derived values.
	q := For(decoy("s1", map[string]any{"bait_network": "8.8.0.0/16", "account_id": "12", "username": "root", "banner": "nope"}))
	if q.Net == "8.8" || q.AccountID == "12" || q.DeployUser == "root" || !strings.HasPrefix(q.Banner, "SSH-2.0-") {
		t.Fatalf("%+v", q)
	}
}

func TestProfileAWSKeyNeverAHandoffKey(t *testing.T) {
	// An ssh decoy's acceptance list only holds L3 handoff keys: never put one in static bait.
	d := decoy("s1", nil)
	d.AWSAccessKeyIDs = []string{"handoff-key-id"}
	if For(d).AccessKeyID == "handoff-key-id" {
		t.Fatal("handoff key leaked into the bait profile")
	}
	d.Type = contract.DecoyTypeAWSCredentials
	d.AWSAccessKeyIDs = []string{"own-key-id", "handoff-key-id"}
	if For(d).AccessKeyID != "own-key-id" {
		t.Fatal("aws_credentials decoys use their own key id")
	}
}

func TestProfileWithoutSeedStillPerDecoy(t *testing.T) {
	a := For(&contract.SensorDecoyConfig{CanaryID: "canary-one"})
	b := For(&contract.SensorDecoyConfig{CanaryID: "canary-two"})
	if a.AccountID == b.AccountID {
		t.Fatal("missing bait_seed must fall back to a per-decoy seed")
	}
}
