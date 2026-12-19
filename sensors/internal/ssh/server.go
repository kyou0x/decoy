// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

// Package ssh implements the SSH honeypot: auth capture and a fake shell.
// Nothing is ever executed on the host.
package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/decoy/sensors/internal/bait"
	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/emit"
	"github.com/decoy/sensors/internal/lure"
	"github.com/decoy/sensors/internal/registry"
	gossh "golang.org/x/crypto/ssh"
)

type Server struct {
	Reg *registry.Holder
	Out emit.Emitter
	Log *slog.Logger
	// Lim is the tarpit limiter (defaults to lure.DefaultLimiter).
	Lim *lure.Limiter
	// HostKeyPEM is an optional OpenSSH/PEM private key; a key is generated when empty.
	HostKeyPEM []byte
	// Handoff issues L3 breadcrumb credentials (the ingest client); nil = none.
	Handoff lure.Handoffer

	handOnce sync.Once
	hand     *lure.HandoffCache
}

func (s *Server) handoffs() *lure.HandoffCache {
	s.handOnce.Do(func() { s.hand = lure.NewHandoffCache() })
	return s.hand
}

func (s *Server) hostKey() (gossh.Signer, error) {
	if len(s.HostKeyPEM) > 0 {
		return gossh.ParsePrivateKey(s.HostKeyPEM)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return gossh.NewSignerFromKey(priv)
}

// Serve accepts connections until ctx is done.
func (s *Server) Serve(ctx context.Context, addr string) error {
	key, err := s.hostKey()
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); _ = ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go s.handle(ctx, c, key)
	}
}

// decoyFor picks the ssh_service decoy for a login: the one whose credentials
// match, else the only one configured, else nil.
func (s *Server) decoyFor(user, pass string) (d *registry.Registry, decoy *contract.SensorDecoyConfig, ok bool) {
	reg := s.Reg.Get()
	all := reg.OfType(contract.DecoyTypeSSHService)
	for _, c := range all {
		if registry.MatchCredential(c, user, pass) {
			return reg, c, true
		}
	}
	for _, c := range all {
		if registry.SettingBool(c, "accept_any_password") {
			return reg, c, true
		}
	}
	if len(all) == 1 {
		return reg, all[0], false
	}
	return reg, nil, false
}

func (s *Server) handle(ctx context.Context, nc net.Conn, key gossh.Signer) {
	defer nc.Close()
	src := emit.SrcFromAddr(nc.RemoteAddr().String())
	if s.relayToCell(nc, src) {
		return
	}
	var matched *contract.SensorDecoyConfig
	var user, pass, clientVer string

	// The banner is sent before auth: it is the first ssh decoy's (setting or profile).
	var first *contract.SensorDecoyConfig
	if all := s.Reg.Get().OfType(contract.DecoyTypeSSHService); len(all) > 0 {
		first = all[0]
	}
	banner := bait.For(first).Banner

	authEvent := func(md gossh.ConnMetadata, cred, password string, decoy *contract.SensorDecoyConfig, ok bool) {
		ev := emit.New(contract.ProtocolSSH, contract.ActionSSHAuth, src)
		if decoy != nil {
			ev.CanaryID = contract.StrPtr(decoy.CanaryID)
		}
		ev.SSH = &contract.SSHDetails{Username: md.User(), Password: password, ClientVersion: string(md.ClientVersion())}
		ev.Exempt = s.Reg.Get().IsExempt(src.IP, string(md.ClientVersion()))
		ev.CredentialUsed = contract.StrPtr(cred)
		st := 1
		if ok {
			st = 0
		}
		ev.Response = &contract.ResponseDetails{Status: st}
		s.Out.Emit(ev)
	}

	cfg := &gossh.ServerConfig{
		ServerVersion: banner,
		MaxAuthTries:  6,
		PasswordCallback: func(md gossh.ConnMetadata, pw []byte) (*gossh.Permissions, error) {
			_, decoy, ok := s.decoyFor(md.User(), string(pw))
			authEvent(md, md.User()+":"+string(pw), string(pw), decoy, ok)
			if ok {
				matched, user, pass, clientVer = decoy, md.User(), string(pw), string(md.ClientVersion())
				return nil, nil
			}
			n, _ := rand.Int(rand.Reader, big.NewInt(600))
			time.Sleep(300*time.Millisecond + time.Duration(n.Int64())*time.Millisecond)
			return nil, gossh.ErrNoAuth
		},
		PublicKeyCallback: func(md gossh.ConnMetadata, k gossh.PublicKey) (*gossh.Permissions, error) {
			_, decoy, _ := s.decoyFor(md.User(), "")
			authEvent(md, "pubkey:"+gossh.FingerprintSHA256(k), "", decoy, false)
			return nil, gossh.ErrNoAuth
		},
	}
	cfg.AddHostKey(key)

	_ = nc.SetDeadline(time.Now().Add(30 * time.Second))
	conn, chans, reqs, err := gossh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	_ = nc.SetDeadline(time.Time{})
	go gossh.DiscardRequests(reqs)

	ev := emit.New(contract.ProtocolSSH, contract.ActionSSHConnect, src)
	if matched != nil {
		ev.CanaryID = contract.StrPtr(matched.CanaryID)
	}
	ev.SSH = &contract.SSHDetails{Username: user, ClientVersion: clientVer}
	ev.Exempt = s.Reg.Get().IsExempt(src.IP, clientVer)
	ev.CredentialUsed = contract.StrPtr(user + ":" + pass)
	ev.Response = &contract.ResponseDetails{Status: 0}
	s.Out.Emit(ev)

	// A login with a chain credential the decoy accepts (not accept_any_password)
	// finds the next breadcrumb in the home directory.
	var crumb *contract.HandoffResponse
	if matched != nil && !s.plain(s.Reg.Get(), src.IP, clientVer) && registry.MatchCredential(matched, user, pass) {
		crumb = s.handoffs().Chain(ctx, s.Handoff, matched, contract.LureChannelSSHFile, user, ev.EventID, src.IP, clientVer)
	}

	// Idle sessions are cut after 10 minutes.
	timer := time.AfterFunc(10*time.Minute, func() { _ = conn.Close() })
	defer timer.Stop()

	for nch := range chans {
		if nch.ChannelType() != "session" {
			_ = nch.Reject(gossh.UnknownChannelType, "unsupported")
			continue
		}
		ch, creqs, err := nch.Accept()
		if err != nil {
			continue
		}
		go s.session(ch, creqs, src, matched, user, pass, clientVer, crumb)
	}
}

func (s *Server) emitCommand(src contract.EventSource, d *contract.SensorDecoyConfig, user, pass, ver, cmd string, start time.Time, sh *shell) {
	ev := emit.New(contract.ProtocolSSH, contract.ActionSSHCommand, src)
	if d != nil {
		ev.CanaryID = contract.StrPtr(d.CanaryID)
	}
	ev.SSH = &contract.SSHDetails{Username: user, Command: cmd, ClientVersion: ver}
	ev.CredentialUsed = contract.StrPtr(user + ":" + pass)
	ev.InstructionCanary = contract.StrPtr(findToken(s.Reg.Get().InstructionTokens(), cmd))
	if sh != nil && sh.pending != nil {
		ev.Lure, ev.Tarpit = sh.pending.Lure, sh.pending.Tarpit
		sh.pending = nil
	}
	if sh != nil {
		ev.LuresServed, sh.served = sh.served, nil
	}
	ev.Exempt = s.Reg.Get().IsExempt(src.IP, ver)
	if ev.Lure == nil && !s.plain(s.Reg.Get(), src.IP, ver) {
		ev.Lure = lure.FindEcho(s.Reg.Get().LureTokens(), []lure.Source{{Via: contract.LureEchoViaSSHCommand, Text: cmd}})
	}
	ev.Response = &contract.ResponseDetails{Status: 0, LatencyMS: int(time.Since(start).Milliseconds())}
	s.Out.Emit(ev)
}

func findToken(tokens []string, s string) string {
	for _, t := range tokens {
		if t != "" && strings.Contains(s, t) {
			return t
		}
	}
	return ""
}

func crlf(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }

func (s *Server) session(ch gossh.Channel, reqs <-chan *gossh.Request, src contract.EventSource,
	d *contract.SensorDecoyConfig, user, pass, ver string, crumb *contract.HandoffResponse) {
	defer ch.Close()
	sh, motd := s.buildShell(src, d, user, ver, crumb)
	pty := false
	for req := range reqs {
		switch req.Type {
		case "pty-req", "env", "window-change":
			if req.Type == "pty-req" {
				pty = true
			}
			_ = req.Reply(true, nil)
		case "exec":
			var p struct{ Cmd string }
			_ = gossh.Unmarshal(req.Payload, &p)
			_ = req.Reply(true, nil)
			start := time.Now()
			out := sh.Run(p.Cmd)
			_, _ = io.WriteString(ch, out)
			s.emitCommand(src, d, user, pass, ver, p.Cmd, start, sh)
			sendExit(ch, 0)
			return
		case "shell":
			_ = req.Reply(true, nil)
			go func() {
				defer ch.Close()
				s.interactive(ch, sh, pty, src, d, user, pass, ver, motd)
				sendExit(ch, 0)
			}()
		default:
			_ = req.Reply(false, nil)
		}
	}
}

func registryInstruction(d *contract.SensorDecoyConfig) string {
	return canaryText(registry.Instruction(d))
}

func sendExit(ch gossh.Channel, code uint32) {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, code)
	_, _ = ch.SendRequest("exit-status", false, b)
}

func (s *Server) interactive(ch gossh.Channel, sh *shell, pty bool, src contract.EventSource,
	d *contract.SensorDecoyConfig, user, pass, ver, motd string) {
	_, _ = io.WriteString(ch, crlf(fmt.Sprintf("Welcome to Ubuntu 24.04 LTS (GNU/Linux %s x86_64)\n\nLast login: %s from %s\n",
		sh.p.Kernel, sh.p.LastLogin.Format("Mon Jan _2 15:04:05 2006"), sh.p.ClientIP)))
	if motd != "" {
		_, _ = io.WriteString(ch, crlf("\n"+motd+"\n"))
		sh.serve(sh.fs.overlayIDs["/etc/motd"]...)
	}
	var line []byte
	buf := make([]byte, 256)
	_, _ = io.WriteString(ch, sh.prompt())
	for {
		n, err := ch.Read(buf)
		if err != nil {
			return
		}
		for _, b := range buf[:n] {
			switch b {
			case '\r', '\n':
				_, _ = io.WriteString(ch, "\r\n")
				cmd := strings.TrimSpace(string(line))
				line = line[:0]
				if cmd != "" {
					start := time.Now()
					out := sh.Run(cmd)
					time.Sleep(time.Duration(10+time.Now().UnixNano()%60) * time.Millisecond)
					_, _ = io.WriteString(ch, crlf(out))
					s.emitCommand(src, d, user, pass, ver, cmd, start, sh)
					if sh.exit {
						return
					}
				}
				_, _ = io.WriteString(ch, sh.prompt())
			case 0x7f, 0x08:
				if len(line) > 0 {
					line = line[:len(line)-1]
					_, _ = io.WriteString(ch, "\b \b")
				}
			case 0x03:
				line = line[:0]
				_, _ = io.WriteString(ch, "^C\r\n"+sh.prompt())
			case 0x04:
				if len(line) == 0 {
					_, _ = io.WriteString(ch, "logout\r\n")
					return
				}
			default:
				if b >= 0x20 && len(line) < 4096 {
					line = append(line, b)
					_, _ = ch.Write([]byte{b})
				}
			}
		}
	}
}

// breadcrumbFile places the next L3 chain credential where an operator would
// keep it: ~/.pgpass for a database, a profile in ~/.aws/credentials for AWS,
// ~/notes/<host>.txt otherwise. The optional L3 ssh_file lure text is added
// as comments (or as the note's first lines).
func breadcrumbFile(d *contract.SensorDecoyConfig, home string, cr *contract.HandoffResponse) (string, string) {
	t := cr.Target
	note := lure.ChainText(d, contract.LureChannelSSHFile, cr)
	var comment strings.Builder
	for _, ln := range strings.Split(note, "\n") {
		if ln = strings.TrimSpace(ln); ln != "" {
			if !strings.HasPrefix(ln, "#") {
				ln = "# " + ln
			}
			comment.WriteString(ln + "\n")
		}
	}
	port := 0
	if t.Port != nil {
		port = *t.Port
	}
	deref := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	switch {
	case t.DecoyType == contract.DecoyTypeDBCredentials:
		db := t.Label
		if db == "" {
			db = "*"
		}
		return home + "/.pgpass", comment.String() + fmt.Sprintf("%s:%d:%s:%s:%s\n", t.Host, port, db, deref(cr.Username), deref(cr.Password))
	case cr.Kind == contract.HandoffKindAWSAccessKey:
		profile := t.Label
		if profile == "" || profile == "default" {
			profile = "prod"
		}
		body := "\n" + comment.String() + "[" + profile + "]\naws_access_key_id = " + deref(cr.AccessKeyID) +
			"\naws_secret_access_key = " + deref(cr.SecretAccessKey) + "\n"
		if t.URL != nil {
			body += "endpoint_url = " + *t.URL + "\n"
		}
		return home + "/.aws/credentials", body
	}
	name := strings.NewReplacer("/", "_", "\\", "_", " ", "_").Replace(t.Host)
	if name == "" {
		name = t.Protocol
	}
	body := lure.BreadcrumbLines(lure.Breadcrumb(cr))
	if note != "" {
		body = note + "\n\n" + body
	}
	return home + "/notes/" + name + ".txt", body
}

func (s *Server) limiter() *lure.Limiter {
	if s.Lim != nil {
		return s.Lim
	}
	return lure.DefaultLimiter
}

// plain reports whether a source gets plain content: lure-exempt, or engagement observe.
func (s *Server) plain(reg *registry.Registry, ip, ver string) bool {
	return reg.IsExempt(ip, ver) || reg.Engagement(ip) == contract.EngagementObserve
}

// buildShell creates the session shell. Sessions on a lured decoy that are neither
// exempt nor observed get the configured lure files layered over the fake filesystem
// (motd, README, .bash_history lines, notes) and, when allowed, the procedural
// /srv/archive tree for the L4 `find` tarpit. Only config text is used, plus
// the L3 breadcrumb credential (crumb, nil = none) as a file in the home dir.
func (s *Server) buildShell(src contract.EventSource, d *contract.SensorDecoyConfig, user, ver string, crumb *contract.HandoffResponse) (*shell, string) {
	p := bait.For(d)
	v := newVFS(p, registryInstruction(d))
	reg := s.Reg.Get()
	if d == nil || s.plain(reg, src.IP, ver) {
		return newShell(user, p, v), ""
	}
	vars := lure.Vars{Host: registry.SettingString(d, "hostname", p.Bastion)}
	v.overlay = map[string]string{}
	v.overlayIDs = map[string][]string{}
	put := func(name, text string, ch contract.LureChannel) {
		v.overlay[name] = text
		v.overlayIDs[name] = lure.ServedIDs(d, ch)
	}
	motd := strings.Join(lure.Texts(d, contract.LureChannelSSHMotd, vars), "\n")
	if motd != "" {
		put("/etc/motd", motd+"\n", contract.LureChannelSSHMotd)
	}
	if ts := lure.Texts(d, contract.LureChannelSSHReadme, vars); len(ts) > 0 {
		put(v.home+"/README", strings.Join(ts, "\n\n")+"\n", contract.LureChannelSSHReadme)
	}
	if ts := lure.Texts(d, contract.LureChannelSSHBashHistory, vars); len(ts) > 0 {
		put(v.home+"/.bash_history", strings.Join(ts, "\n")+"\n", contract.LureChannelSSHBashHistory)
	}
	for i, t := range lure.Texts(d, contract.LureChannelSSHFile, vars) {
		name := "/opt/app/NOTES.txt"
		if i > 0 {
			name = fmt.Sprintf("/opt/app/NOTES-%d.txt", i+1)
		}
		put(name, t+"\n", contract.LureChannelSSHFile)
	}
	if crumb != nil {
		name, body := breadcrumbFile(d, v.home, crumb)
		v.overlay[name] += body
	}
	sh := newShell(user, p, v)
	lim := s.limiter()
	if lim.Enabled(d.Tarpit) {
		sh.fs.archive, sh.fs.archiveSeed = true, d.Tarpit.Seed
		sh.tp = &tarpitCtx{lim: lim, d: d, srcIP: src.IP, maxConc: reg.TarpitMaxConcurrent, vars: vars}
	}
	return sh, motd
}
