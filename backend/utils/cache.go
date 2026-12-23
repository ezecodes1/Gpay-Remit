package utils

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Gpay-Remit/gpay-remit/metrics"
	"github.com/redis/go-redis/v9"
)

var (
	// activeRedis is the client the app uses; nil while Redis is unavailable.
	// It is atomic because the health monitor publishes it on recovery.
	activeRedis atomic.Pointer[redis.Client]
	// configuredRedis is the client InitRedis built, kept even when Redis was
	// down at startup so the health monitor can keep pinging it.
	configuredRedis   atomic.Pointer[redis.Client]
	ctx               = context.Background()
	evictionMu        sync.Mutex
	lastEvicted       uint64
	hasEvictionSample bool
)

const DefaultCacheTTL = 5 * time.Minute

// ErrCacheUnavailable is returned when Redis is not available
var ErrCacheUnavailable = errors.New("cache service unavailable")

// Redis returns the active Redis client, or nil while Redis is unavailable.
// Load it once per operation instead of calling it repeatedly.
func Redis() *redis.Client {
	return activeRedis.Load()
}

// AddRedisHook installs a hook on the configured client, including when Redis
// was down at startup. Call it after InitRedis and before starting the monitors.
func AddRedisHook(hook redis.Hook) {
	if client := configuredRedis.Load(); client != nil {
		client.AddHook(hook)
	}
}

// latencyHook records every Redis round trip in redis_command_latency_seconds.
type latencyHook struct{}

func (latencyHook) DialHook(next redis.DialHook) redis.DialHook {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return next(ctx, network, addr)
	}
}

func (latencyHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		start := time.Now()
		err := next(ctx, cmd)
		metrics.RedisCommandLatency.Observe(time.Since(start).Seconds())
		return err
	}
}

func (latencyHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		start := time.Now()
		err := next(ctx, cmds)
		metrics.RedisCommandLatency.Observe(time.Since(start).Seconds())
		return err
	}
}

// InitRedis initializes the Redis client with connection pool configuration (#202)
func InitRedis(addr string, password string, db int) error {
	// Configure connection pool for better resource management
	client := redis.NewClient(&redis.Options{
		Addr:            addr,
		Password:        password,
		DB:              db,
		PoolSize:        10,              // Maximum number of connections
		MinIdleConns:    2,               // Minimum idle connections to maintain
		ConnMaxIdleTime: 5 * time.Minute, // Close idle connections after this time
		DialTimeout:     5 * time.Second, // Connection timeout
		ReadTimeout:     3 * time.Second, // Read timeout
		WriteTimeout:    3 * time.Second, // Write timeout
	})

	client.AddHook(latencyHook{})
	configuredRedis.Store(client)

	// Test connection with short timeout - don't panic if Redis is unavailable
	pingCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	_, err := client.Ping(pingCtx).Result()
	if err != nil {
		// Log warning but continue - application should function without Redis
		fmt.Printf("WARNING: Redis unavailable at startup: %v — caching disabled until it recovers\n", err)
		activeRedis.Store(nil) // nil triggers graceful degradation
		return nil             // Don't return error - this is graceful degradation
	}

	activeRedis.Store(client)
	fmt.Println("INFO: Redis connection established successfully")
	return nil
}

// GetCached retrieves a value from the cache and unmarshals it into dest
// Returns cache miss (false, nil) when Redis is unavailable for graceful degradation (#202)
func GetCached(key string, dest interface{}) (bool, error) {
	return GetCachedContext(ctx, key, dest)
}

// GetCachedContext retrieves a cached value while preserving request tracing.
func GetCachedContext(requestContext context.Context, key string, dest interface{}) (bool, error) {
	client := Redis()
	if client == nil {
		metrics.CacheOperationsTotal.WithLabelValues("get", "unavailable").Inc()
		// Redis unavailable - return cache miss to fall back to source of truth
		return false, nil
	}

	val, err := client.Get(requestContext, key).Result()
	if err == redis.Nil {
		metrics.CacheOperationsTotal.WithLabelValues("get", "miss").Inc()
		return false, nil
	} else if err != nil {
		metrics.CacheOperationsTotal.WithLabelValues("get", "error").Inc()
		// Redis error - log at debug level and return cache miss for graceful degradation
		fmt.Printf("DEBUG: Redis Get error for key %s: %v\n", key, err)
		return false, nil
	}

	err = json.Unmarshal([]byte(val), dest)
	if err != nil {
		metrics.CacheOperationsTotal.WithLabelValues("get", "error").Inc()
		return false, err
	}

	metrics.CacheOperationsTotal.WithLabelValues("get", "hit").Inc()
	return true, nil
}

// SetCached stores a value in the cache with a TTL
// Silently continues when Redis is unavailable for graceful degradation (#202)
func SetCached(key string, value interface{}, ttl time.Duration) error {
	return SetCachedContext(ctx, key, value, ttl)
}

// SetCachedContext stores a value while preserving request tracing.
func SetCachedContext(requestContext context.Context, key string, value interface{}, ttl time.Duration) error {
	client := Redis()
	if client == nil {
		metrics.CacheOperationsTotal.WithLabelValues("set", "unavailable").Inc()
		// Redis unavailable - log at debug level and continue
		fmt.Printf("DEBUG: Redis unavailable, skipping cache set for key %s\n", key)
		return nil
	}
	if ttl <= 0 {
		ttl = DefaultCacheTTL
	}

	data, err := json.Marshal(value)
	if err != nil {
		metrics.CacheOperationsTotal.WithLabelValues("set", "error").Inc()
		return err
	}

	err = client.Set(requestContext, key, data, ttl).Err()
	if err != nil {
		metrics.CacheOperationsTotal.WithLabelValues("set", "error").Inc()
		// Redis error - log at debug level and continue (don't propagate error)
		fmt.Printf("DEBUG: Redis Set error for key %s: %v\n", key, err)
		return nil
	}

	metrics.CacheOperationsTotal.WithLabelValues("set", "success").Inc()
	return nil
}

// DeleteCached removes a value from the cache
// Silently continues when Redis is unavailable for graceful degradation (#202)
func DeleteCached(key string) error {
	client := Redis()
	if client == nil {
		metrics.CacheOperationsTotal.WithLabelValues("delete", "unavailable").Inc()
		// Redis unavailable - log at debug level and continue
		fmt.Printf("DEBUG: Redis unavailable, skipping cache delete for key %s\n", key)
		return nil
	}

	err := client.Del(ctx, key).Err()
	if err != nil {
		metrics.CacheOperationsTotal.WithLabelValues("delete", "error").Inc()
		// Redis error - log at debug level and continue (don't propagate error)
		fmt.Printf("DEBUG: Redis Del error for key %s: %v\n", key, err)
		return nil
	}

	metrics.CacheOperationsTotal.WithLabelValues("delete", "success").Inc()
	return nil
}

// StartRedisStatsCollector samples Redis' cumulative eviction count so the
// exported counter can be alerted on with rate(gpay_remit_redis_evicted_keys_total[5m]).
func StartRedisStatsCollector(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	go func() {
		collectRedisEvictions(ctx)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				collectRedisEvictions(ctx)
			}
		}
	}()
}

func collectRedisEvictions(parent context.Context) {
	client := Redis()
	if client == nil {
		return
	}
	infoCtx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	info, err := client.Info(infoCtx, "stats").Result()
	if err != nil {
		return
	}
	var evicted uint64
	for _, line := range strings.Split(info, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok && key == "evicted_keys" {
			evicted, err = strconv.ParseUint(strings.TrimSpace(value), 10, 64)
			if err != nil {
				return
			}
			break
		}
	}

	evictionMu.Lock()
	defer evictionMu.Unlock()
	if !hasEvictionSample || evicted < lastEvicted {
		metrics.RedisEvictedKeysTotal.Add(float64(evicted))
	} else if evicted > lastEvicted {
		metrics.RedisEvictedKeysTotal.Add(float64(evicted - lastEvicted))
	}
	lastEvicted = evicted
	hasEvictionSample = true
}

// PingRedis checks Redis availability for health checks
// Returns ErrCacheUnavailable when Redis is not available (#202)
func PingRedis() error {
	client := Redis()
	if client == nil {
		return ErrCacheUnavailable
	}

	pingCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	_, err := client.Ping(pingCtx).Result()
	if err != nil {
		return ErrCacheUnavailable
	}

	return nil
}

// Cache is the key/value cache surface used by services that need to be
// testable without a live Redis. RedisCache is the production implementation.
type Cache interface {
	Get(key string, dest interface{}) (bool, error)
	Set(key string, value interface{}, ttl time.Duration) error
}

// ContextCache allows callers to propagate request contexts to Redis.
type ContextCache interface {
	GetContext(ctx context.Context, key string, dest interface{}) (bool, error)
	SetContext(ctx context.Context, key string, value interface{}, ttl time.Duration) error
}

// RedisCache adapts the package-level helpers above to the Cache interface.
// It degrades to cache misses / no-ops when Redis is unavailable.
type RedisCache struct{}

// Get implements Cache.
func (RedisCache) Get(key string, dest interface{}) (bool, error) {
	return GetCached(key, dest)
}

// Set implements Cache.
func (RedisCache) Set(key string, value interface{}, ttl time.Duration) error {
	return SetCached(key, value, ttl)
}

// GetContext implements ContextCache.
func (RedisCache) GetContext(ctx context.Context, key string, dest interface{}) (bool, error) {
	return GetCachedContext(ctx, key, dest)
}

// SetContext implements ContextCache.
func (RedisCache) SetContext(ctx context.Context, key string, value interface{}, ttl time.Duration) error {
	return SetCachedContext(ctx, key, value, ttl)
}

// StartRedisHealthMonitor pings Redis every interval (10s by default) and sets
// redis_up to 1 or 0, so an outage is visible between health-endpoint probes.
// If Redis was down at startup, the first successful ping enables it for the
// app without a restart.
func StartRedisHealthMonitor(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	go func() {
		pingRedisForMetrics(ctx)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				pingRedisForMetrics(ctx)
			}
		}
	}()
}

func pingRedisForMetrics(parent context.Context) {
	client := configuredRedis.Load()
	if client == nil {
		metrics.RedisUp.Set(0)
		return
	}
	pingCtx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()

	// latencyHook records the round trip.
	if err := client.Ping(pingCtx).Err(); err != nil {
		metrics.RedisUp.Set(0)
		return
	}
	metrics.RedisUp.Set(1)
	if activeRedis.CompareAndSwap(nil, client) {
		fmt.Println("INFO: Redis is reachable again, caching enabled")
	}
}
