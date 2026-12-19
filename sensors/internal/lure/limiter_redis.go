// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package lure

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/decoy/sensors/internal/contract"
)

// DefaultRedisPrefix keeps every tarpit key in one Redis Cluster hash slot, so
// the scripts below may touch the session and the active set together.
const DefaultRedisPrefix = "{decoy:tarpit}:"

const redisTimeout = 250 * time.Millisecond

// admitScript applies the memory store's admission rules atomically.
// KEYS: session hash, active-session sorted set.
// ARGV: now ms, max bytes, max duration ms, max concurrent, active window ms, idle ms, member.
var admitScript = redis.NewScript(`
local now = tonumber(ARGV[1])
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', now - tonumber(ARGV[5]))
local s = redis.call('HMGET', KEYS[1], 'start', 'last', 'bytes')
local start, bytes
if not s[1] or (now - tonumber(s[2])) > tonumber(ARGV[6]) then
  local active = redis.call('ZCARD', KEYS[2])
  if redis.call('ZSCORE', KEYS[2], ARGV[7]) then active = active - 1 end
  if active >= tonumber(ARGV[4]) then return {0, 0, 0} end
  start, bytes = now, 0
  redis.call('DEL', KEYS[1])
  redis.call('HSET', KEYS[1], 'start', start, 'bytes', 0)
else
  start, bytes = tonumber(s[1]), tonumber(s[3])
end
local elapsed = now - start
if bytes >= tonumber(ARGV[2]) or elapsed >= tonumber(ARGV[3]) then return {0, 0, 0} end
redis.call('HSET', KEYS[1], 'last', now)
redis.call('PEXPIRE', KEYS[1], ARGV[6])
redis.call('ZADD', KEYS[2], now, ARGV[7])
redis.call('PEXPIRE', KEYS[2], ARGV[6])
return {1, tonumber(ARGV[2]) - bytes, tonumber(ARGV[3]) - elapsed}
`)

// recordScript adds served bytes to a live session.
// KEYS: session hash, active set. ARGV: now ms, bytes, depth, idle ms, member.
var recordScript = redis.NewScript(`
if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
redis.call('HINCRBY', KEYS[1], 'bytes', ARGV[2])
redis.call('HSET', KEYS[1], 'last', ARGV[1])
local d = tonumber(redis.call('HGET', KEYS[1], 'depth') or '0')
if tonumber(ARGV[3]) > d then redis.call('HSET', KEYS[1], 'depth', ARGV[3]) end
redis.call('PEXPIRE', KEYS[1], ARGV[4])
redis.call('ZADD', KEYS[2], ARGV[1], ARGV[5])
return 1
`)

// redisStore shares tarpit sessions across sensor replicas. Every replica that
// uses the same Redis and prefix shares the per-session quotas and one
// concurrent-session cap. Redis errors fail closed: no tarpit is served.
type redisStore struct {
	rdb    redis.UniversalClient
	prefix string
	log    *slog.Logger

	warnMu   sync.Mutex
	lastWarn time.Time
}

// NewRedisLimiter builds a limiter whose state lives in Redis.
func NewRedisLimiter(c Caps, rdb redis.UniversalClient, prefix string, log *slog.Logger) *Limiter {
	if prefix == "" {
		prefix = DefaultRedisPrefix
	}
	if log == nil {
		log = slog.Default()
	}
	return &Limiter{env: c, store: &redisStore{rdb: rdb, prefix: prefix, log: log}, Now: time.Now}
}

// ConfigureSharedLimiter points DefaultLimiter at Redis when
// DECOY_TARPIT_REDIS_URL is set; otherwise it keeps the per-process store.
// Call it before building handlers, which copy DefaultLimiter.
func ConfigureSharedLimiter(getenv func(string) string, log *slog.Logger) error {
	url := getenv(contract.EnvTarpitRedisURL)
	if url == "" {
		return nil
	}
	if log == nil {
		log = slog.Default()
	}
	opts, err := redis.ParseURL(url)
	if err != nil {
		// Do not echo the URL: it may carry a password.
		return fmt.Errorf("invalid %s", contract.EnvTarpitRedisURL)
	}
	rdb := redis.NewClient(opts)
	DefaultLimiter = NewRedisLimiter(CapsFromEnv(getenv), rdb, getenv(contract.EnvTarpitRedisPrefix), log)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := rdb.Ping(ctx).Err(); err != nil {
		log.Warn("tarpit redis unreachable; tarpit responses are refused until it is", "err", err)
	}
	return nil
}

func (r *redisStore) keys(key string) []string {
	return []string{r.prefix + "s:" + key, r.prefix + "active"}
}

func (r *redisStore) warn(op string, err error) {
	r.warnMu.Lock()
	defer r.warnMu.Unlock()
	if time.Since(r.lastWarn) < time.Minute {
		return
	}
	r.lastWarn = time.Now()
	r.log.Warn("tarpit redis "+op+" failed; tarpit refused (fail closed)", "err", err)
}

func (r *redisStore) admit(key string, now time.Time, lim limits) (Grant, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), redisTimeout)
	defer cancel()
	res, err := admitScript.Run(ctx, r.rdb, r.keys(key),
		now.UnixMilli(), lim.maxBytes, lim.maxDur.Milliseconds(), lim.maxConc,
		activeWindow.Milliseconds(), sessionIdle.Milliseconds(), key,
	).Int64Slice()
	if err != nil {
		r.warn("admit", err)
		return Grant{}, false
	}
	if len(res) != 3 || res[0] != 1 {
		return Grant{}, false
	}
	return Grant{Key: key, Remaining: res[1], Budget: time.Duration(res[2]) * time.Millisecond}, true
}

func (r *redisStore) record(key string, bytes int64, depth int, now time.Time) {
	ctx, cancel := context.WithTimeout(context.Background(), redisTimeout)
	defer cancel()
	err := recordScript.Run(ctx, r.rdb, r.keys(key),
		now.UnixMilli(), bytes, depth, sessionIdle.Milliseconds(), key,
	).Err()
	if err != nil && !errors.Is(err, redis.Nil) {
		r.warn("record", err)
	}
}

func (r *redisStore) stats(key string, now time.Time) (int64, int64) {
	ctx, cancel := context.WithTimeout(context.Background(), redisTimeout)
	defer cancel()
	vals, err := r.rdb.HMGet(ctx, r.keys(key)[0], "start", "bytes").Result()
	if err != nil || len(vals) != 2 || vals[0] == nil {
		return 0, 0
	}
	start, _ := strconv.ParseInt(fmt.Sprint(vals[0]), 10, 64)
	bytes, _ := strconv.ParseInt(fmt.Sprint(vals[1]), 10, 64)
	return bytes, now.UnixMilli() - start
}
