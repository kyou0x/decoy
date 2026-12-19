// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package ssh

import (
	"strings"
	"testing"

	"github.com/decoy/sensors/internal/bait"
	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/emit"
	"github.com/decoy/sensors/internal/registry"
)

func baitDecoy(seed string) contract.SensorDecoyConfig {
	ic := "ic-SSH-" + seed
	return contract.SensorDecoyConfig{CanaryID: "ssh-" + seed, Type: contract.DecoyTypeSSHService, Status: "active",
		BaitSeed: seed, InstructionCanary: &ic}
}

// baitShell is the shell a matched login on decoy d gets.
func baitShell(t *testing.T, d contract.SensorDecoyConfig) *shell {
	t.Helper()
	h := registry.NewHolder()
	h.Apply(contract.SensorConfig{Decoys: []contract.SensorDecoyConfig{d}})
	sh, _ := (&Server{Reg: h, Out: &emit.Recorder{}}).buildShell(contract.EventSource{IP: "203.0.113.7"}, h.Get().Decoys[0], "", "SSH-2.0-OpenSSH_9.6", nil)
	return sh
}

var baitCommands = []string{"cat /etc/hostname", "cat /etc/hosts", "cat ~/.aws/credentials", "cat ~/.bash_history",
	"cat ~/projects/deploy.sh", "cat /var/log/auth.log", "aws sts get-caller-identity", "aws s3 ls", "hostname", "ifconfig"}

func TestFsrootRenderedPerSeed(t *testing.T) {
	t.Setenv("DECOY_DECOY_DOMAIN", "example.com")
	t.Setenv("DECOY_DECOY_INTERNAL_DOMAIN", "corp.example.internal")
	a, a2, b := baitShell(t, baitDecoy("seed-a")), baitShell(t, baitDecoy("seed-a")), baitShell(t, baitDecoy("seed-b"))
	for _, cmd := range baitCommands {
		oa, ob := a.Run(cmd), b.Run(cmd)
		if oa == "" || oa != a2.Run(cmd) {
			t.Errorf("%s: unstable or empty for one seed: %q", cmd, oa)
		}
		if oa == ob {
			t.Errorf("%s: same output for two seeds:\n%s", cmd, oa)
		}
		if strings.Contains(strings.ToLower(oa), "tessiva") {
			t.Errorf("%s: demo literal served without the demo domains:\n%s", cmd, oa)
		}
	}
	p := bait.For(&contract.SensorDecoyConfig{Type: contract.DecoyTypeSSHService, BaitSeed: "seed-a"})
	hosts := a.Run("cat /etc/hosts")
	if !strings.Contains(hosts, p.DBPrimaryIP+" "+p.DBPrimary+".corp.example.internal") {
		t.Fatalf("hosts does not follow the profile:\n%s", hosts)
	}
	if got := a.Run("cat ~/.aws/credentials"); !strings.Contains(got, "aws_access_key_id = "+p.AccessKeyID) {
		t.Fatal(got)
	}
	if !strings.Contains(a.prompt(), "@"+p.Bastion+":~$") || a.cwd != "/home/"+p.DeployUser {
		t.Fatalf("prompt %q cwd %q", a.prompt(), a.cwd)
	}
	// Every template placeholder is filled; {{INSTRUCTION}} is filled per read.
	for abs, content := range a.fs.tree.files {
		got, _ := a.fs.read(abs)
		if strings.Contains(got, "{{") || strings.Contains(got, "\r") {
			t.Errorf("%s not fully rendered:\n%s", abs, content)
		}
	}
	if notes := a.Run("cat ~/notes.txt"); !strings.Contains(notes, "ic-SSH-seed-a") || !strings.Contains(notes, p.AppUser) {
		t.Fatalf("notes: %q", notes)
	}
}

func TestFsrootFollowsConfiguredDomainsAndSettings(t *testing.T) {
	t.Setenv("DECOY_DECOY_DOMAIN", "tessivabank.com.br")
	t.Setenv("DECOY_DECOY_INTERNAL_DOMAIN", "tessiva.internal")
	d := baitDecoy("seed-a")
	d.Settings = map[string]any{"hostname": "bastion-02.tessiva.internal", "username": "deploy"}
	sh := baitShell(t, d)
	if got := sh.Run("cat /etc/hostname"); got != "bastion-02\n" {
		t.Fatalf("hostname %q", got)
	}
	if hosts := sh.Run("cat /etc/hosts"); !strings.Contains(hosts, " bastion-02.tessiva.internal bastion-02\n") {
		t.Fatal(hosts)
	}
	if out := sh.Run("aws s3 ls"); !strings.Contains(out, " tessiva-") {
		t.Fatal(out)
	}
	if sh.Run("cat /home/deploy/.bash_history") == "" || sh.Run("pwd") != "/home/deploy\n" {
		t.Fatal("deploy home missing")
	}
}

func TestRenderTreeCachedPerProfile(t *testing.T) {
	p := bait.For(&contract.SensorDecoyConfig{BaitSeed: "cache-seed"})
	if renderTree(p) != renderTree(bait.For(&contract.SensorDecoyConfig{BaitSeed: "cache-seed"})) {
		t.Fatal("same profile rendered twice")
	}
	if renderTree(p) == renderTree(bait.For(&contract.SensorDecoyConfig{BaitSeed: "other-seed"})) {
		t.Fatal("different profiles share a tree")
	}
}
