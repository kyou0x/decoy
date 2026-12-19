// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

// Package db implements a PostgreSQL-protocol listener that captures the
// startup message (user, database, application_name) and the cleartext
// password, then always fails authentication. It never talks to a real database.
package db

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/emit"
	"github.com/decoy/sensors/internal/registry"
)

const (
	maxStartup = 8192
	sslRequest = 80877103
	gssRequest = 80877104
	cancelReq  = 80877102
	protoV3    = 196608
)

type Listener struct {
	Reg *registry.Holder
	Out emit.Emitter
	Log *slog.Logger
}

// Serve accepts connections until ctx is done.
func (l *Listener) Serve(ctx context.Context, addr string) error {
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
		go l.handle(c)
	}
}

func readMsg(c net.Conn, first bool) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint32(hdr[:]))
	if n < 4 || n > maxStartup {
		return nil, errors.New("bad length")
	}
	buf := make([]byte, n-4)
	_, err := io.ReadFull(c, buf)
	return buf, err
}

func pgError(msg string) []byte {
	body := []byte("SFATAL\x00VFATAL\x00C28P01\x00M" + msg + "\x00\x00")
	out := make([]byte, 5+len(body))
	out[0] = 'E'
	binary.BigEndian.PutUint32(out[1:], uint32(4+len(body))) // #nosec G115 -- msg is a short fixed string
	copy(out[5:], body)
	return out
}

func (l *Listener) handle(c net.Conn) {
	defer c.Close()
	start := time.Now()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	var params map[string]string
	for i := 0; i < 3; i++ {
		msg, err := readMsg(c, true)
		if err != nil || len(msg) < 4 {
			return
		}
		code := binary.BigEndian.Uint32(msg[:4])
		switch code {
		case sslRequest, gssRequest:
			if _, err := c.Write([]byte("N")); err != nil {
				return
			}
			continue
		case cancelReq:
			return
		case protoV3:
			params = map[string]string{}
			parts := strings.Split(string(msg[4:]), "\x00")
			for j := 0; j+1 < len(parts); j += 2 {
				if parts[j] == "" {
					break
				}
				params[parts[j]] = parts[j+1]
			}
		default:
			return
		}
		break
	}
	if params == nil {
		return
	}
	user, database, app := params["user"], params["database"], params["application_name"]
	if database == "" {
		database = user
	}

	// Ask for a cleartext password so the attempt is fully captured.
	password := ""
	if _, err := c.Write([]byte{'R', 0, 0, 0, 8, 0, 0, 0, 3}); err == nil {
		var t [1]byte
		if _, err := io.ReadFull(c, t[:]); err == nil && t[0] == 'p' {
			if body, err := readMsg(c, false); err == nil {
				password = strings.TrimRight(string(body), "\x00")
			}
		}
	}
	time.Sleep(time.Duration(150+time.Now().UnixNano()%250) * time.Millisecond)
	_, _ = c.Write(pgError(`password authentication failed for user "` + user + `"`))

	reg := l.Reg.Get()
	var matched *contract.SensorDecoyConfig
	for _, d := range reg.OfType(contract.DecoyTypeDBCredentials) {
		if registry.MatchCredential(d, user, password) || hasUser(d, user) {
			matched = d
			break
		}
	}
	src := emit.SrcFromAddr(c.RemoteAddr().String())
	ev := emit.New(contract.ProtocolDB, contract.ActionDBConnect, src)
	if matched != nil {
		ev.CanaryID = contract.StrPtr(matched.CanaryID)
	}
	ev.DB = &contract.DBDetails{Username: user, Database: database, ApplicationName: app}
	if user != "" || password != "" {
		ev.CredentialUsed = contract.StrPtr(user + ":" + password)
	}
	ev.Response = &contract.ResponseDetails{Status: 1, LatencyMS: int(time.Since(start).Milliseconds())}
	l.Out.Emit(ev)
}

func hasUser(d *contract.SensorDecoyConfig, user string) bool {
	if user == "" {
		return false
	}
	for _, c := range d.Credentials {
		if c.Username == user {
			return true
		}
	}
	return registry.SettingString(d, "username", "") == user
}
