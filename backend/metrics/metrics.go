package metrics

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var (
	// Technical metrics: HTTP request counts, latency histogram, errors
	HTTPRequestsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "gpay_remit",
			Name:      "http_requests_total",
			Help:      "Total number of HTTP requests processed.",
		},
		[]string{"method", "handler", "status"},
	)

	HTTPRequestDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Namespace: "gpay_remit",
			Name:      "http_request_duration_seconds",
			Help:      "Histogram of HTTP request latency in seconds.",
			Buckets:   prometheus.DefBuckets,
		},
		[]string{"method", "handler"},
	)

	SystemErrorsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "gpay_remit",
			Name:      "system_errors_total",
			Help:      "Total number of system and application errors.",
		},
		[]string{"type", "component"},
	)

	// Business metrics: Payments, amounts, error tracking
	PaymentsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "gpay_remit",
			Name:      "payments_total",
			Help:      "Total number of payments processed.",
		},
		[]string{"status", "currency"},
	)

	PaymentAmountTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "gpay_remit",
			Name:      "payment_amount_total",
			Help:      "Cumulative volume of payment amounts processed.",
		},
		[]string{"currency"},
	)

	PaymentErrorsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "gpay_remit",
			Name:      "payment_errors_total",
			Help:      "Total number of failed payment attempts.",
		},
		[]string{"reason", "component"},
	)

	ContractStorageEntries = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: "gpay_remit",
			Name:      "contract_storage_entries",
			Help:      "Current number of tracked contract storage entries.",
		},
		[]string{"contract"},
	)

	ContractStorageThresholdExceeded = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "gpay_remit",
			Name:      "contract_storage_threshold_exceeded_total",
			Help:      "Storage threshold alerts emitted for contracts.",
		},
		[]string{"contract"},
	)
)

var (
	// ExchangeRateLookupsTotal counts exchange rate lookups by where the rate
	// was served from: cache, oracle or stale. A rising stale share means the
	// oracle is unhealthy; a low cache share means the TTL is too short.
	ExchangeRateLookupsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "gpay_remit",
			Name:      "exchange_rate_lookups_total",
			Help:      "Exchange rate lookups by served source (cache, oracle, stale).",
		},
		[]string{"source"},
	)

	// WebhookRetryAttemptsTotal counts every webhook delivery attempt that is a
	// retry (not the first attempt). kind is "inline" for short in-line retries
	// of the initial delivery or "scheduled" for backoff-worker retries; outcome
	// is "success" or "failure".
	WebhookRetryAttemptsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "gpay_remit",
			Name:      "webhook_retry_attempts_total",
			Help:      "Webhook delivery retry attempts by kind and outcome.",
		},
		[]string{"kind", "outcome"},
	)

	// WebhookDeadLettersTotal counts deliveries moved to the dead-letter queue.
	// reason is "client_error" (4xx, never retried) or "retries_exhausted".
	WebhookDeadLettersTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "gpay_remit",
			Name:      "webhook_dead_letters_total",
			Help:      "Webhook deliveries moved to the dead-letter queue by reason.",
		},
		[]string{"reason"},
	)

	// Database connection pool metrics
	DBOpenConnections = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Namespace: "gpay_remit",
			Name:      "db_open_connections",
			Help:      "Current number of open database connections.",
		},
	)

	DBInUseConnections = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Namespace: "gpay_remit",
			Name:      "db_in_use_connections",
			Help:      "Current number of in-use database connections.",
		},
	)

	DBIdleConnections = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Namespace: "gpay_remit",
			Name:      "db_idle_connections",
			Help:      "Current number of idle database connections.",
		},
	)

	DBWaitCount = prometheus.NewCounter(
		prometheus.CounterOpts{
			Namespace: "gpay_remit",
			Name:      "db_wait_count_total",
			Help:      "Total number of connections waited for.",
		},
	)

	DBWaitDuration = prometheus.NewCounter(
		prometheus.CounterOpts{
			Namespace: "gpay_remit",
			Name:      "db_wait_duration_seconds_total",
			Help:      "Total time blocked waiting for a new connection in seconds.",
		},
	)

	// Redis cache hit/miss metrics
	RedisHitsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Namespace: "gpay_remit",
			Name:      "redis_hits_total",
			Help:      "Total number of Redis cache hits.",
		},
	)

	RedisMissesTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Namespace: "gpay_remit",
			Name:      "redis_misses_total",
			Help:      "Total number of Redis cache misses.",
		},
	)

	// Webhook delivery counters by status and event
	WebhookDeliveriesTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "gpay_remit",
			Name:      "webhook_deliveries_total",
			Help:      "Total number of webhook deliveries by status and event.",
		},
		[]string{"status", "event"},
	)
	// Infrastructure availability: Redis and Horizon reachability, plus DB pool gauges.
	RedisUp = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Namespace: "gpay_remit",
			Name:      "redis_up",
			Help:      "1 if the most recent Redis ping succeeded, 0 otherwise.",
		},
	)

	RedisCommandLatency = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Namespace: "gpay_remit",
			Name:      "redis_command_latency_seconds",
			Help:      "Latency of Redis commands in seconds, including the health-check PING.",
			Buckets:   prometheus.DefBuckets,
		},
	)

	CacheOperationsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "gpay_remit",
			Name:      "cache_operations_total",
			Help:      "Cache operations by operation and outcome (hit, miss, success, error, unavailable).",
		},
		[]string{"operation", "result"},
	)

	RedisEvictedKeysTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Namespace: "gpay_remit",
			Name:      "redis_evicted_keys_total",
			Help:      "Total number of keys evicted by Redis, sampled from INFO stats.",
		},
	)

	// ContractUp is 1 when the contract's pause state could be read over
	// Soroban RPC, 0 when it could not (#513).
	ContractUp = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: "gpay_remit",
			Name:      "contract_up",
			Help:      "1 if the contract's state was read over Soroban RPC on the last check, 0 otherwise.",
		},
		[]string{"contract"},
	)

	// ContractPaused is 1 while the contract reports itself paused (#513).
	ContractPaused = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: "gpay_remit",
			Name:      "contract_paused",
			Help:      "1 if the contract reported itself paused on the last check, 0 otherwise.",
		},
		[]string{"contract"},
	)

	StellarHorizonUp = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Namespace: "gpay_remit",
			Name:      "stellar_horizon_up",
			Help:      "1 if the most recent Stellar Horizon probe succeeded, 0 otherwise.",
		},
	)

	DBConnectionsInUse = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Namespace: "gpay_remit",
			Name:      "db_connections_in_use",
			Help:      "Number of database connections currently in use.",
		},
	)

	DBConnectionsMax = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Namespace: "gpay_remit",
			Name:      "db_connections_max",
			Help:      "Configured maximum number of open database connections.",
		},
	)

)

// Background worker metrics (#528). Labels are the worker name, a small fixed set.
var (
	WorkerRunsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "gpay_remit",
			Name:      "worker_runs_total",
			Help:      "Completed background worker cycles, by worker.",
		},
		[]string{"worker"},
	)

	WorkerErrorsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "gpay_remit",
			Name:      "worker_errors_total",
			Help:      "Background worker cycles that returned an error, by worker.",
		},
		[]string{"worker"},
	)

	WorkerLastRunTimestamp = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: "gpay_remit",
			Name:      "worker_last_run_timestamp",
			Help:      "Unix time of the last completed cycle, by worker.",
		},
		[]string{"worker"},
	)
)

func init() {
	prometheus.MustRegister(
		HTTPRequestsTotal,
		RedisUp,
		RedisCommandLatency,
		CacheOperationsTotal,
		RedisEvictedKeysTotal,
		StellarHorizonUp,
		ContractUp,
		ContractPaused,
		DBConnectionsInUse,
		DBConnectionsMax,
		HTTPRequestDuration,
		SystemErrorsTotal,
		PaymentsTotal,
		PaymentAmountTotal,
		PaymentErrorsTotal,
		ExchangeRateLookupsTotal,
		WebhookRetryAttemptsTotal,
		WebhookDeadLettersTotal,
		DBOpenConnections,
		DBInUseConnections,
		DBIdleConnections,
		DBWaitCount,
		DBWaitDuration,
		RedisHitsTotal,
		RedisMissesTotal,
		WebhookDeliveriesTotal,
		ContractStorageEntries,
		ContractStorageThresholdExceeded,
		WorkerRunsTotal,
		WorkerErrorsTotal,
		WorkerLastRunTimestamp,
	)
}

// Handler returns standard Prometheus metrics HTTP handler.
func Handler() http.Handler {
	return promhttp.Handler()
}

// RecordDBStats updates database pool metrics from sql.DBStats.
func RecordDBStats(open, inUse, idle int, waitCount int64, waitDurationSeconds float64) {
	DBOpenConnections.Set(float64(open))
	DBInUseConnections.Set(float64(inUse))
	DBIdleConnections.Set(float64(idle))
	if waitCount > 0 {
		DBWaitCount.Add(float64(waitCount))
	}
	if waitDurationSeconds > 0 {
		DBWaitDuration.Add(waitDurationSeconds)
	}
}

// RecordRedisHit records a Redis cache hit.
func RecordRedisHit() {
	RedisHitsTotal.Inc()
}

// RecordRedisMiss records a Redis cache miss.
func RecordRedisMiss() {
	RedisMissesTotal.Inc()
}

// RecordWebhookDelivery records a webhook delivery attempt outcome.
func RecordWebhookDelivery(status, event string) {
	WebhookDeliveriesTotal.WithLabelValues(status, event).Inc()
}

// RecordContractStorage updates the storage gauge and increments the threshold
// alert counter when a contract's tracked entry count exceeds its threshold.
func RecordContractStorage(contract string, entries, threshold uint64) {
	ContractStorageEntries.WithLabelValues(contract).Set(float64(entries))
	if entries > threshold {
		ContractStorageThresholdExceeded.WithLabelValues(contract).Inc()
	}
}

// RecordHTTPRequest updates HTTP request counters and duration histograms.
func RecordHTTPRequest(method, handler, status string, durationSeconds float64) {
	HTTPRequestsTotal.WithLabelValues(method, handler, status).Inc()
	HTTPRequestDuration.WithLabelValues(method, handler).Observe(durationSeconds)
}

// RecordPayment records business metrics for payment operations.
func RecordPayment(status, currency string, amount float64) {
	PaymentsTotal.WithLabelValues(status, currency).Inc()
	if amount > 0 {
		PaymentAmountTotal.WithLabelValues(currency).Add(amount)
	}
}

// RecordPaymentError increments the payment error counter.
func RecordPaymentError(reason, component string) {
	PaymentErrorsTotal.WithLabelValues(reason, component).Inc()
}

// RecordSystemError increments system error counters.
func RecordSystemError(errType, component string) {
	SystemErrorsTotal.WithLabelValues(errType, component).Inc()
}
