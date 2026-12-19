// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

// Package client talks to the Decoy ingest API: config pull, heartbeat, and
// batched HMAC-signed event delivery with a bounded in-memory queue.
package client

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/decoy/sensors/internal/contract"
)

const (
	DefaultQueueCap   = 10000
	DefaultFlushEvery = 2 * time.Second
	DefaultPoll       = 30 * time.Second
	maxBackoff        = 30 * time.Second
)

// Sign returns the X-Decoy-Signature value for a raw body.
func Sign(token string, body []byte) string {
	m := hmac.New(sha256.New, []byte(token))
	m.Write(body)
	return contract.SignaturePrefix + hex.EncodeToString(m.Sum(nil))
}

// Options configure a Client.
type Options struct {
	BaseURL    string
	Token      string
	Kind       contract.SensorKind
	Version    string
	HTTP       *http.Client
	QueueCap   int
	FlushEvery time.Duration
	Poll       time.Duration // overrides the pulled poll interval when > 0
	Log        *slog.Logger
	OnConfig   func(contract.SensorConfig)
}

// Client is safe for concurrent use. Emit never blocks.
type Client struct {
	o         Options
	startedAt contract.Timestamp
	hostname  string

	mu       sync.Mutex
	queue    []contract.Event
	wake     chan struct{}
	dropped  atomic.Int64
	sensorID atomic.Value // string
	cfgVer   atomic.Value // string
}

func New(o Options) *Client {
	if o.HTTP == nil {
		o.HTTP = &http.Client{Timeout: 10 * time.Second}
	}
	if o.QueueCap <= 0 {
		o.QueueCap = DefaultQueueCap
	}
	if o.FlushEvery <= 0 {
		o.FlushEvery = DefaultFlushEvery
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	o.BaseURL = strings.TrimRight(o.BaseURL, "/")
	h, _ := os.Hostname()
	c := &Client{o: o, startedAt: contract.Now(), hostname: h, wake: make(chan struct{}, 1)}
	c.sensorID.Store("")
	c.cfgVer.Store("")
	return c
}

// SensorID is known after the first config pull.
func (c *Client) SensorID() string { return c.sensorID.Load().(string) }

// Dropped is the number of events dropped because the queue was full.
func (c *Client) Dropped() int64 { return c.dropped.Load() }

// QueueDepth is the number of queued events.
func (c *Client) QueueDepth() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.queue)
}

// Emit queues an event; when the queue is full the oldest event is dropped.
func (c *Client) Emit(e contract.Event) {
	c.mu.Lock()
	if len(c.queue) >= c.o.QueueCap {
		c.queue = c.queue[1:]
		c.dropped.Add(1)
	}
	c.queue = append(c.queue, e)
	full := len(c.queue) >= contract.BatchMax
	c.mu.Unlock()
	if full {
		select {
		case c.wake <- struct{}{}:
		default:
		}
	}
}

func (c *Client) do(ctx context.Context, method, path string, body []byte) ([]byte, int, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.o.BaseURL+path, rd)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.o.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(contract.SignatureHeader, Sign(c.o.Token, body))
	}
	resp, err := c.o.HTTP.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return b, resp.StatusCode, nil
}

// FetchConfig pulls GET /ingest/v1/config.
func (c *Client) FetchConfig(ctx context.Context) (contract.SensorConfig, error) {
	var cfg contract.SensorConfig
	b, code, err := c.do(ctx, http.MethodGet, contract.PathConfig, nil)
	if err != nil {
		return cfg, err
	}
	if code != http.StatusOK {
		return cfg, fmt.Errorf("config: status %d", code)
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return cfg, fmt.Errorf("config: %w", err)
	}
	c.sensorID.Store(cfg.SensorID)
	c.cfgVer.Store(cfg.ConfigVersion)
	if c.o.OnConfig != nil {
		c.o.OnConfig(cfg)
	}
	return cfg, nil
}

// Heartbeat posts POST /ingest/v1/heartbeat and returns the server's config version.
func (c *Client) Heartbeat(ctx context.Context) (contract.HeartbeatResponse, error) {
	var hr contract.HeartbeatResponse
	body, _ := json.Marshal(contract.HeartbeatRequest{
		SensorID: c.SensorID(), Kind: c.o.Kind, Version: c.o.Version, Hostname: c.hostname,
		StartedAt: c.startedAt, QueueDepth: c.QueueDepth(), DroppedEvents: int(c.Dropped()),
		ConfigVersion: c.cfgVer.Load().(string),
	})
	b, code, err := c.do(ctx, http.MethodPost, contract.PathHeartbeat, body)
	if err != nil {
		return hr, err
	}
	if code != http.StatusOK {
		return hr, fmt.Errorf("heartbeat: status %d", code)
	}
	return hr, json.Unmarshal(b, &hr)
}

// SendBatch posts one batch. retry reports whether the failure is transient.
func (c *Client) SendBatch(ctx context.Context, evs []contract.Event) (retry bool, err error) {
	sid := c.SensorID()
	for i := range evs {
		if evs[i].SensorID == "" {
			evs[i].SensorID = sid
		}
	}
	body, err := json.Marshal(contract.EventBatch{Events: evs})
	if err != nil {
		return false, err
	}
	_, code, err := c.do(ctx, http.MethodPost, contract.PathEvents, body)
	if err != nil {
		return true, err
	}
	switch {
	case code >= 200 && code < 300:
		return false, nil
	case code == 429 || code >= 500 || code == 401 || code == 403:
		// 401/403 may be a sensor not yet enrolled/enabled: keep retrying.
		return true, fmt.Errorf("events: status %d", code)
	default:
		return false, fmt.Errorf("events: status %d (batch dropped)", code)
	}
}

func (c *Client) take() []contract.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := min(len(c.queue), contract.BatchMax)
	out := append([]contract.Event(nil), c.queue[:n]...)
	c.queue = c.queue[n:]
	return out
}

func (c *Client) requeue(evs []contract.Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.queue = append(evs, c.queue...)
	if over := len(c.queue) - c.o.QueueCap; over > 0 {
		c.queue = c.queue[over:]
		c.dropped.Add(int64(over))
	}
}

// Flush sends queued events once (used on shutdown and by tests).
func (c *Client) Flush(ctx context.Context) error {
	for {
		evs := c.take()
		if len(evs) == 0 {
			return nil
		}
		retry, err := c.SendBatch(ctx, evs)
		if err != nil {
			if retry {
				c.requeue(evs)
			}
			return err
		}
	}
}

// Run blocks until ctx is done: config pull + heartbeat loop and the sender.
func (c *Client) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); c.controlLoop(ctx) }()
	go func() { defer wg.Done(); c.sendLoop(ctx) }()
	wg.Wait()
	fctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = c.Flush(fctx)
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (c *Client) controlLoop(ctx context.Context) {
	backoff := time.Second
	poll := DefaultPoll
	for ctx.Err() == nil {
		cfg, err := c.FetchConfig(ctx)
		if err == nil {
			if cfg.PollIntervalS > 0 {
				poll = time.Duration(cfg.PollIntervalS) * time.Second
			}
			break
		}
		c.o.Log.Warn("config pull failed", "err", err, "retry_in", backoff.String())
		if !sleep(ctx, backoff) {
			return
		}
		backoff = min(backoff*2, maxBackoff)
	}
	if c.o.Poll > 0 {
		poll = c.o.Poll
	}
	t := time.NewTicker(poll)
	defer t.Stop()
	hbFail := time.Duration(0)
	for {
		hr, err := c.Heartbeat(ctx)
		if err != nil {
			c.o.Log.Warn("heartbeat failed", "err", err)
			hbFail = min(max(hbFail*2, time.Second), maxBackoff)
		} else {
			hbFail = 0
			if hr.ConfigVersion != c.cfgVer.Load().(string) {
				if _, err := c.FetchConfig(ctx); err != nil {
					c.o.Log.Warn("config pull failed", "err", err)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		// Plain periodic pull as well, in case the heartbeat never reports a change.
		if _, err := c.FetchConfig(ctx); err != nil {
			c.o.Log.Warn("config pull failed", "err", err)
		}
	}
}

func (c *Client) sendLoop(ctx context.Context) {
	t := time.NewTicker(c.o.FlushEvery)
	defer t.Stop()
	backoff := time.Duration(0)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-c.wake:
		}
		if backoff > 0 {
			if !sleep(ctx, backoff) {
				return
			}
		}
		for ctx.Err() == nil {
			evs := c.take()
			if len(evs) == 0 {
				backoff = 0
				break
			}
			retry, err := c.SendBatch(ctx, evs)
			if err == nil {
				backoff = 0
				continue
			}
			c.o.Log.Warn("event delivery failed", "err", err, "events", len(evs), "retry", retry)
			if retry {
				c.requeue(evs)
				backoff = min(max(backoff*2, time.Second), maxBackoff)
			}
			break
		}
	}
}

// Handoff performs the L3 credential handoff (POST /ingest/v1/handoff). The
// control plane answers 201 with the plaintext credential; any other status
// (501 until the endpoint is live) is an error and callers degrade to no credential.
func (c *Client) Handoff(ctx context.Context, req contract.HandoffRequest) (contract.HandoffResponse, error) {
	var out contract.HandoffResponse
	body, err := json.Marshal(req)
	if err != nil {
		return out, err
	}
	b, code, err := c.do(ctx, http.MethodPost, contract.PathHandoff, body)
	if err != nil {
		return out, err
	}
	if code != http.StatusCreated && code != http.StatusOK {
		return out, fmt.Errorf("handoff: status %d", code)
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return out, err
	}
	return out, nil
}
