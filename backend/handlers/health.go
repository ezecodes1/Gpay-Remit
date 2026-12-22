package handlers

import (
	"context"
	"database/sql"
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"github.com/Gpay-Remit/gpay-remit/config"
	"github.com/Gpay-Remit/gpay-remit/lifecycle"
	"github.com/Gpay-Remit/gpay-remit/metrics"
	"github.com/Gpay-Remit/gpay-remit/utils"
	"gorm.io/gorm"
)

type HealthHandler struct {
	DB          *gorm.DB
	Cfg         *config.Config
	RedisClient *redis.Client
	// Contracts reads on-chain contract state for /health/contracts. When nil
	// it is built from Cfg.SorobanRPCURL on first use.
	Contracts utils.ContractViewCaller
}

func NewHealthHandler(db *gorm.DB, cfg *config.Config) *HealthHandler {
	return &HealthHandler{DB: db, Cfg: cfg}
}

func NewHealthHandlerWithRedis(db *gorm.DB, cfg *config.Config, rdb *redis.Client) *HealthHandler {
	return &HealthHandler{DB: db, Cfg: cfg, RedisClient: rdb}
}

type dependencyStatus struct {
	Status  string `json:"status"`
	Latency string `json:"latency,omitempty"`
	Error   string `json:"error,omitempty"`
}

type dbPoolMetrics struct {
	MaxOpenConnections int           `json:"max_open_connections"`
	OpenConnections    int           `json:"open_connections"`
	InUse              int           `json:"in_use"`
	Idle               int           `json:"idle"`
	WaitCount          int64         `json:"wait_count"`
	WaitDuration       time.Duration `json:"wait_duration_ns"`
}

type databaseStatus struct {
	dependencyStatus
	Pool *dbPoolMetrics `json:"pool,omitempty"`
}

type healthResponse struct {
	Status       string                 `json:"status"`
	Service      string                 `json:"service"`
	Timestamp    string                 `json:"timestamp"`
	Dependencies map[string]interface{} `json:"dependencies,omitempty"`
}

// checkAll probes every dependency concurrently.
//
// Sequential probing made the endpoint's worst case the *sum* of the individual
// timeouts (2s database + 3s Horizon + 2s Redis = 7s). A Kubernetes probe
// typically gives 1-3s, so a single partitioned dependency would time out the
// probe itself and the pod would be restarted or pulled from service without
// any indication of which dependency was at fault. Run concurrently, the worst
// case is the slowest single check.
func (h *HealthHandler) checkAll() (databaseStatus, dependencyStatus, dependencyStatus) {
	var (
		wg      sync.WaitGroup
		db      databaseStatus
		horizon dependencyStatus
		redis   dependencyStatus
	)

	wg.Add(3)
	go func() { defer wg.Done(); db = h.checkDatabase() }()
	go func() { defer wg.Done(); horizon = h.checkHorizon() }()
	go func() { defer wg.Done(); redis = h.checkRedis() }()
	wg.Wait()

	return db, horizon, redis
}

// Health returns detailed health status including all dependencies.
func (h *HealthHandler) Health(c *gin.Context) {
	if lifecycle.IsShuttingDown() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"status": "shutting_down", "service": "gpay-remit-api"})
		return
	}
	dbStatus, horizonStatus, redisStatus := h.checkAll()

	overall := "healthy"
	httpStatus := http.StatusOK
	// "unconfigured" is a known, non-fatal state — Redis is optional.
	if dbStatus.Status != "healthy" || horizonStatus.Status != "healthy" ||
		(redisStatus.Status != "healthy" && redisStatus.Status != "unconfigured") {
		overall = "degraded"
		httpStatus = http.StatusServiceUnavailable
	}

	c.JSON(httpStatus, healthResponse{
		Status:    overall,
		Service:   "gpay-remit-api",
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Dependencies: map[string]interface{}{
			"database": dbStatus,
			"horizon":  horizonStatus,
			"redis":    redisStatus,
		},
	})
}

// Ready checks database, Horizon, and Redis — used for Kubernetes readiness probes.
func (h *HealthHandler) Ready(c *gin.Context) {
	// Draining: report not ready so the load balancer stops routing here while
	// in-flight requests finish (#526).
	if lifecycle.IsShuttingDown() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"status": "shutting_down"})
		return
	}
	dbStatus, horizonStatus, redisStatus := h.checkAll()

	// "unconfigured" is non-fatal for readiness — allow the pod to serve traffic.
	if dbStatus.Status != "healthy" || horizonStatus.Status != "healthy" ||
		(redisStatus.Status != "healthy" && redisStatus.Status != "unconfigured") {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"status":   "not_ready",
			"database": dbStatus,
			"horizon":  horizonStatus,
			"redis":    redisStatus,
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "ready"})
}

// Live reports whether the process itself is running — used for Kubernetes
// liveness probes.
//
// Deliberately does not touch the database, Horizon or Redis. Liveness answers
// "should this container be restarted?", and restarting the API because
// Postgres is briefly unreachable makes an outage worse: every replica dies at
// once and none of them can serve the cached or degraded responses they
// otherwise could. Dependency state belongs on readiness, which pulls the pod
// out of the load balancer without killing it.
func (h *HealthHandler) Live(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"status":    "alive",
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
}

func (h *HealthHandler) checkDatabase() databaseStatus {
	if h.DB == nil {
		return databaseStatus{dependencyStatus: dependencyStatus{Status: "unhealthy", Error: "database not configured"}}
	}
	start := time.Now()
	sqlDB, err := h.DB.DB()
	if err != nil {
		return databaseStatus{dependencyStatus: dependencyStatus{Status: "unhealthy", Error: err.Error()}}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := sqlDB.PingContext(ctx); err != nil {
		return databaseStatus{dependencyStatus: dependencyStatus{Status: "unhealthy", Error: err.Error()}}
	}
	pool := collectPoolMetrics(sqlDB)
	metrics.DBConnectionsInUse.Set(float64(pool.InUse))
	metrics.DBConnectionsMax.Set(float64(pool.MaxOpenConnections))
	return databaseStatus{
		dependencyStatus: dependencyStatus{Status: "healthy", Latency: time.Since(start).String()},
		Pool:             pool,
	}
}

func collectPoolMetrics(sqlDB *sql.DB) *dbPoolMetrics {
	stats := sqlDB.Stats()
	return &dbPoolMetrics{
		MaxOpenConnections: stats.MaxOpenConnections,
		OpenConnections:    stats.OpenConnections,
		InUse:              stats.InUse,
		Idle:               stats.Idle,
		WaitCount:          stats.WaitCount,
		WaitDuration:       stats.WaitDuration,
	}
}

func (h *HealthHandler) checkHorizon() dependencyStatus {
	status := h.probeHorizon()
	if status.Status == "healthy" {
		metrics.StellarHorizonUp.Set(1)
	} else {
		metrics.StellarHorizonUp.Set(0)
	}
	return status
}

func (h *HealthHandler) probeHorizon() dependencyStatus {
	if h.Cfg == nil || h.Cfg.HorizonURL == "" {
		return dependencyStatus{Status: "unhealthy", Error: "horizon URL not configured"}
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if err := utils.CheckHorizon(ctx, h.Cfg.HorizonURL); err != nil {
		return dependencyStatus{Status: "unhealthy", Error: err.Error()}
	}
	return dependencyStatus{Status: "healthy", Latency: time.Since(start).String()}
}

func (h *HealthHandler) checkRedis() dependencyStatus {
	client := h.RedisClient
	if client == nil {
		// Redis may have recovered since startup, when the handler was built.
		client = utils.Redis()
	}
	if client == nil {
		metrics.RedisUp.Set(0)
		return dependencyStatus{Status: "unconfigured", Error: "redis client not initialized"}
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if err := client.Ping(ctx).Err(); err != nil {
		metrics.RedisUp.Set(0)
		return dependencyStatus{Status: "unhealthy", Error: err.Error()}
	}
	metrics.RedisUp.Set(1)
	return dependencyStatus{Status: "healthy", Latency: time.Since(start).String()}
}

// contractHealthTimeout bounds the whole /health/contracts check. The views of
// every contract run concurrently, so this is the slowest single RPC call.
const contractHealthTimeout = 8 * time.Second

func (h *HealthHandler) contractCaller() utils.ContractViewCaller {
	if h.Contracts != nil {
		return h.Contracts
	}
	return utils.NewSorobanContractReader(h.Cfg.SorobanRPCURL, h.Cfg.NetworkPassphrase)
}

// ContractHealth reports the on-chain state of the remittance hub and payment
// escrow contracts: pause state, admin, version, oracle, AML and KYC config
// (#513).
//
// Responds 200 when every configured contract is healthy, degraded (readable
// but with a missing config or a failed optional read) or none is configured,
// and 503 when any contract is paused or its state cannot be read, so the
// endpoint can be used directly by an uptime probe.
func (h *HealthHandler) ContractHealth(c *gin.Context) {
	var targets []utils.ContractTarget
	if h.Cfg != nil {
		targets = utils.DefaultContractTargets(h.Cfg.ContractID, h.Cfg.EscrowContractID)
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), contractHealthTimeout)
	defer cancel()

	var report utils.ContractHealthReport
	if len(targets) == 0 {
		report = utils.CheckContracts(ctx, nil, nil)
	} else {
		report = utils.CheckContracts(ctx, h.contractCaller(), targets)
	}

	status := http.StatusOK
	if report.Status == utils.ContractStatusPaused || report.Status == utils.ContractStatusUnreachable {
		status = http.StatusServiceUnavailable
	}
	c.JSON(status, report)
}
