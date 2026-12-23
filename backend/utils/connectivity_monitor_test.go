package utils

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Gpay-Remit/gpay-remit/metrics"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func gaugeValue(t *testing.T, g prometheus.Gauge) float64 {
	t.Helper()
	var m dto.Metric
	require.NoError(t, g.Write(&m))
	return m.GetGauge().GetValue()
}

func redisLatencySamples(t *testing.T) uint64 {
	t.Helper()
	var m dto.Metric
	require.NoError(t, metrics.RedisCommandLatency.Write(&m))
	return m.GetHistogram().GetSampleCount()
}

// serveFakeRedis answers PING with PONG and every other command with an error,
// which go-redis accepts for its optional connection handshake.
func serveFakeRedis(t *testing.T, addr string) (stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	require.NoError(t, err)
	var conns []net.Conn
	accepted := make(chan net.Conn, 64)
	go func() {
		defer close(accepted)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- conn
			go func() {
				defer conn.Close()
				r := bufio.NewReader(conn)
				for {
					header, err := r.ReadString('\n')
					if err != nil {
						return
					}
					args := 0
					for _, c := range strings.TrimSpace(strings.TrimPrefix(header, "*")) {
						args = args*10 + int(c-'0')
					}
					var name string
					for i := 0; i < args; i++ {
						if _, err := r.ReadString('\n'); err != nil {
							return
						}
						arg, err := r.ReadString('\n')
						if err != nil {
							return
						}
						if i == 0 {
							name = strings.ToUpper(strings.TrimSpace(arg))
						}
					}
					reply := "-ERR unknown command\r\n"
					if name == "PING" {
						reply = "+PONG\r\n"
					}
					if _, err := conn.Write([]byte(reply)); err != nil {
						return
					}
				}
			}()
		}
	}()
	return func() {
		ln.Close()
		for c := range accepted {
			conns = append(conns, c)
		}
		for _, c := range conns {
			c.Close()
		}
	}
}

func restoreRedis(t *testing.T) {
	t.Helper()
	active, configured := activeRedis.Load(), configuredRedis.Load()
	t.Cleanup(func() {
		activeRedis.Store(active)
		configuredRedis.Store(configured)
	})
}

func TestRedisMonitorTracksOutageAndRecovery(t *testing.T) {
	restoreRedis(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())

	// Redis is down at startup.
	require.NoError(t, InitRedis(addr, "", 0))
	defer configuredRedis.Load().Close()
	require.Nil(t, Redis())
	pingRedisForMetrics(context.Background())
	assert.Equal(t, 0.0, gaugeValue(t, metrics.RedisUp))

	// It comes up: the metric flips and the app starts using it, no restart.
	stop := serveFakeRedis(t, addr)
	before := redisLatencySamples(t)
	require.Eventually(t, func() bool {
		pingRedisForMetrics(context.Background())
		return gaugeValue(t, metrics.RedisUp) == 1
	}, 10*time.Second, 50*time.Millisecond)
	assert.NotNil(t, Redis())
	assert.Greater(t, redisLatencySamples(t), before)

	// It goes down again after startup.
	stop()
	pingRedisForMetrics(context.Background())
	assert.Equal(t, 0.0, gaugeValue(t, metrics.RedisUp))
}

func TestStartRedisHealthMonitorPingsOnInterval(t *testing.T) {
	restoreRedis(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	defer serveFakeRedis(t, addr)()
	require.NoError(t, InitRedis(addr, "", 0))
	defer configuredRedis.Load().Close()

	before := redisLatencySamples(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	StartRedisHealthMonitor(ctx, 10*time.Millisecond)
	assert.Eventually(t, func() bool {
		return redisLatencySamples(t) >= before+3
	}, 5*time.Second, 10*time.Millisecond)
}

func TestCheckHorizon(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
	}))
	assert.NoError(t, CheckHorizon(context.Background(), srv.URL))
	status = http.StatusServiceUnavailable
	assert.ErrorContains(t, CheckHorizon(context.Background(), srv.URL), "503")
	srv.Close()
	assert.Error(t, CheckHorizon(context.Background(), srv.URL))
	assert.Error(t, CheckHorizon(context.Background(), " "))
}

func TestHorizonMonitorTracksOutageAndRecovery(t *testing.T) {
	var down atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if down.Load() {
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	metrics.StellarHorizonUp.Set(0)
	StartHorizonMonitor(ctx, srv.URL, 10*time.Millisecond)

	is := func(want float64) func() bool {
		return func() bool { return gaugeValue(t, metrics.StellarHorizonUp) == want }
	}
	require.Eventually(t, is(1), 5*time.Second, 5*time.Millisecond)
	down.Store(true)
	require.Eventually(t, is(0), 5*time.Second, 5*time.Millisecond)
	down.Store(false)
	require.Eventually(t, is(1), 5*time.Second, 5*time.Millisecond)
}
