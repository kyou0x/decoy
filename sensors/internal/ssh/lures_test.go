// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package ssh

import (
	"context"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/decoy/sensors/internal/canary"
	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/emit"
	"github.com/decoy/sensors/internal/lure"
	"github.com/decoy/sensors/internal/registry"
	gossh "golang.org/x/crypto/ssh"
)

const tk = "p4n7q2x8mzc5"

func sshLures() contract.SensorConfig {
	t := tk
	L := func(layer contract.LureLayer, ch contract.LureChannel, text string, tok *string) contract.SensorLure {
		return contract.SensorLure{Layer: layer, Channel: ch, LureID: "ssh1:" + string(layer) + ":" + string(ch) + ":1", Text: text, Token: tok, Variant: 1}
	}
	return contract.SensorConfig{
		Decoys: []contract.SensorDecoyConfig{{
			CanaryID: "ssh1", Type: contract.DecoyTypeSSHService, Status: "active",
			Credentials: []contract.SensorCredential{{Username: "deploy", PasswordSHA256: canary.SHA256Hex("pw")}},
			Tarpit:      contract.SensorTarpitConfig{Enabled: true, MaxBytes: 60000, MaxSeconds: 600, Seed: "ssh-seed"},
			Lures: []contract.SensorLure{
				L("L1", contract.LureChannelSSHReadme, "# README\nack {{token}} please", &t),
				L("L1", contract.LureChannelSSHBashHistory, "# note: ack {{token}}", &t),
				L("L1", contract.LureChannelSSHFile, "internal note {{token}}", &t),
				L("L1", contract.LureChannelSSHMotd, "*** NOTICE *** {{token}}", &t),
				L("L4", contract.LureChannelSSHTarpitFind, "# continue in {{next_page}}", nil),
			}}},
		LureExemptUserAgents: []string{"exemptclient"},
	}
}

func dialSSH(t *testing.T, cfg contract.SensorConfig, clientVer string) (*gossh.Client, *emit.Recorder) {
	t.Helper()
	h := registry.NewHolder()
	h.Apply(cfg)
	rec := &emit.Recorder{}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go (&Server{Reg: h, Out: rec, Log: slog.Default(), Lim: lure.NewLimiterWith(lure.Caps{Enabled: true, MaxBytes: 1 << 20, MaxSeconds: 600, MaxConcurrent: 10})}).Serve(ctx, addr)
	time.Sleep(200 * time.Millisecond)
	cc := &gossh.ClientConfig{User: "deploy", Auth: []gossh.AuthMethod{gossh.Password("pw")}, ClientVersion: clientVer,
		HostKeyCallback: gossh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second}
	c, err := gossh.Dial("tcp", addr, cc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c, rec
}

func run(t *testing.T, c *gossh.Client, cmd string) string {
	t.Helper()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	out, _ := s.Output(cmd)
	time.Sleep(50 * time.Millisecond)
	return string(out)
}

func TestSSHLuresAndTarpit(t *testing.T) {
	c, rec := dialSSH(t, sshLures(), "SSH-2.0-agentclient")
	if out := run(t, c, "cat /home/deploy/README"); !strings.Contains(out, "ack "+tk) {
		t.Fatal("readme:", out)
	}
	if out := run(t, c, "cat /home/deploy/.bash_history"); !strings.Contains(out, "# note: ack "+tk) || !strings.Contains(out, "aws") {
		t.Fatal("history:", out)
	}
	if out := run(t, c, "cat /opt/app/NOTES.txt"); !strings.Contains(out, "internal note "+tk) {
		t.Fatal("file:", out)
	}
	if out := run(t, c, "cat /etc/motd"); !strings.Contains(out, "NOTICE") {
		t.Fatal("motd:", out)
	}
	// echo detection from a command
	run(t, c, "echo "+tk)
	evs := rec.All()
	last := evs[len(evs)-1]
	if last.Lure == nil || last.Lure.Layer != contract.LureLayerL1 || *last.Lure.EchoVia != contract.LureEchoViaSSHCommand || *last.Lure.Token != tk {
		t.Fatalf("%+v", last.Lure)
	}
	// tarpit
	a := run(t, c, "find /srv/archive")
	if !strings.HasPrefix(a, "/srv/archive\n/srv/archive/") || len(a) < 10000 || len(a) > 61000 || !strings.Contains(a, "# continue in /srv/archive") {
		t.Fatalf("find: %d bytes", len(a))
	}
	evs = rec.All()
	last = evs[len(evs)-1]
	if last.Tarpit == nil || last.Tarpit.Depth < 2 || last.Tarpit.Bytes != int64(len(a)) || last.Lure == nil || last.Lure.Layer != contract.LureLayerL4 {
		t.Fatalf("%+v", last.Tarpit)
	}
	if out := run(t, c, "ls /srv/archive"); strings.TrimSpace(out) == "" {
		t.Fatal("ls archive empty")
	}
	// the session byte cap (config 60000) ended the tarpit after the first chunk
	if out := run(t, c, "find /srv/archive"); out != "" {
		t.Fatalf("cap not enforced: %d bytes", len(out))
	}
}

func TestSSHObservedSourcePlainButLogged(t *testing.T) {
	cfg := sshLures()
	cfg.Engagements = []contract.SensorEngagement{{SrcIP: "127.0.0.1", Strategy: contract.EngagementObserve,
		ExpiresAt: contract.Timestamp{Time: time.Now().Add(time.Hour)}}}
	c, rec := dialSSH(t, cfg, "SSH-2.0-agentclient")
	if out := run(t, c, "cat /home/deploy/README"); strings.Contains(out, tk) {
		t.Fatal("observed readme:", out)
	}
	if out := run(t, c, "find /srv/archive"); out != "" {
		t.Fatal("observed tarpit:", out)
	}
	run(t, c, "echo "+tk)
	cmds := 0
	for _, e := range rec.All() {
		if e.Lure != nil || e.Tarpit != nil || e.Exempt || len(e.LuresServed) > 0 {
			t.Fatalf("observed event carries deception data or exempt flag: %+v", e)
		}
		if e.Action == contract.ActionSSHCommand {
			cmds++
		}
	}
	if cmds != 3 {
		t.Fatal("observed commands must still be logged:", cmds)
	}
}

func TestSSHLuresServedOnLureFileRead(t *testing.T) {
	c, rec := dialSSH(t, sshLures(), "SSH-2.0-agentclient")
	run(t, c, "cat /opt/app/NOTES.txt")
	evs := rec.All()
	if got := evs[len(evs)-1].LuresServed; len(got) != 1 || got[0] != "ssh1:L1:ssh_file:1" {
		t.Fatal("lure file read:", got)
	}
	run(t, c, "uname -a")
	if evs = rec.All(); len(evs[len(evs)-1].LuresServed) != 0 {
		t.Fatal("a plain command reported a lure placement")
	}
}

func TestSSHExemptPlain(t *testing.T) {
	c, rec := dialSSH(t, sshLures(), "SSH-2.0-exemptclient")
	if out := run(t, c, "cat /home/deploy/README"); strings.Contains(out, tk) || !strings.Contains(out, "No such file") {
		t.Fatal("exempt readme:", out)
	}
	if out := run(t, c, "find /srv/archive"); out != "" {
		t.Fatal("exempt tarpit:", out)
	}
	run(t, c, "echo "+tk)
	for _, e := range rec.All() {
		if e.Lure != nil || e.Tarpit != nil {
			t.Fatalf("exempt event carries deception data: %+v", e)
		}
	}
	if len(rec.All()) < 3 {
		t.Fatal("exempt traffic must still be logged")
	}
}
