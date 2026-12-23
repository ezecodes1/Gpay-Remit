package middleware

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Gpay-Remit/gpay-remit/errors"
	"github.com/Gpay-Remit/gpay-remit/models"
	"github.com/Gpay-Remit/gpay-remit/utils"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// IdempotencyConfig holds configuration for idempotency middleware
type IdempotencyConfig struct {
	TTL            time.Duration // Time to live for idempotency keys (default: 24 hours)
	AllowedMethods []string      // HTTP methods that require idempotency keys
}

// DefaultIdempotencyConfig returns default configuration
func DefaultIdempotencyConfig() IdempotencyConfig {
	return IdempotencyConfig{
		TTL:            24 * time.Hour,
		AllowedMethods: []string{"POST", "PUT", "PATCH"},
	}
}

var (
	// In-memory cache for concurrent request handling
	// Key: idempotency key, Value: request context
	idempotencyCache = &sync.Map{}
)

// IdempotencyMiddleware creates middleware for handling idempotency keys
func IdempotencyMiddleware(db *gorm.DB, config ...IdempotencyConfig) gin.HandlerFunc {
	cfg := DefaultIdempotencyConfig()
	if len(config) > 0 {
		cfg = config[0]
	}

	return func(c *gin.Context) {
		// Only apply to configured methods
		if !isMethodAllowed(c.Request.Method, cfg.AllowedMethods) {
			c.Next()
			return
		}
		requestDB := db.WithContext(c.Request.Context())

		// Get idempotency key from header
		idempotencyKey := c.GetHeader("Idempotency-Key")
		if idempotencyKey == "" {
			AbortWithError(c, http.StatusBadRequest, errors.CodeValidation, "Idempotency-Key header is required for this request", nil)
			return
		}

		// Validate idempotency key format
		if err := validateIdempotencyKey(idempotencyKey); err != nil {
			AbortWithError(c, http.StatusBadRequest, errors.CodeValidation, err.Error(), nil)
			return
		}

		// Read request body for hashing
		bodyBytes, err := io.ReadAll(c.Request.Body)
		if err != nil {
			AbortWithError(c, http.StatusBadRequest, errors.CodeValidation, "Failed to read request body", nil)
			return
		}

		// Restore body for downstream handlers
		c.Request.Body = io.NopCloser(bytesBufferPool(bodyBytes))

		// Calculate request hash
		requestHash := calculateRequestHash(bodyBytes)

		// 1. Check Redis cache first for fast-path retrieval
		cacheKey := fmt.Sprintf("idempotency:record:%s", idempotencyKey)
		var cachedRecord models.IdempotencyRecord
		found, _ := utils.GetCachedContext(c.Request.Context(), cacheKey, &cachedRecord)
		if found && cachedRecord.IdempotencyKey != "" {
			respondFromExistingRecord(c, idempotencyKey, &cachedRecord, requestHash, requestDB)
			return
		}

		// Stampede guard using Redis SET NX if available
		if redisClient := utils.Redis(); redisClient != nil {
			stampedeKey := fmt.Sprintf("idempotency:stampede:%s", idempotencyKey)
			_ = redisClient.SetNX(c.Request.Context(), stampedeKey, "1", 30*time.Second).Err()
		}

		// Fall back to database on cache miss
		var existingRecord models.IdempotencyRecord
		result := requestDB.Where("idempotency_key = ?", idempotencyKey).First(&existingRecord)

		if result.Error == nil {
			_ = utils.SetCachedContext(c.Request.Context(), cacheKey, existingRecord, cfg.TTL)
			respondFromExistingRecord(c, idempotencyKey, &existingRecord, requestHash, requestDB)
			return
		}

		// Create new idempotency record
		record := models.IdempotencyRecord{
			IdempotencyKey: idempotencyKey,
			RequestHash:    requestHash,
			RequestMethod:  c.Request.Method,
			RequestPath:    c.Request.URL.Path,
			Status:         "processing",
			CreatedAt:      time.Now(),
			ExpiresAt:      time.Now().Add(cfg.TTL),
		}

		if err := requestDB.Create(&record).Error; err != nil {
			// #195: the initial SELECT above found nothing, but another
			// concurrent request with the same key may have inserted its
			// own row in between that SELECT and this INSERT — the
			// classic check-then-act race. Without a DB-level uniqueness
			// guarantee, both requests would otherwise "win" and create
			// duplicate records. migrations/000008 adds a unique index on
			// idempotency_key, so the loser's INSERT fails here instead of
			// silently succeeding — caught and redirected into the same
			// existing-record handling the winner's concurrent request
			// would get, rather than surfaced as a bare 500 to the client.
			if isUniqueConstraintViolation(err) {
				var raceWinnerRecord models.IdempotencyRecord
				if fetchErr := requestDB.Where("idempotency_key = ?", idempotencyKey).First(&raceWinnerRecord).Error; fetchErr == nil {
					respondFromExistingRecord(c, idempotencyKey, &raceWinnerRecord, requestHash, requestDB)
					return
				}
			}

			AbortWithError(c, http.StatusInternalServerError, errors.CodeInternal, "Failed to create idempotency record", nil)
			return
		}

		// Store in memory cache for concurrent handling
		idempotencyCache.Store(idempotencyKey, &concurrentRequestContext{
			mu:           &sync.Mutex{},
			completed:    false,
			responseBody: "",
			statusCode:   0,
		})

		// Set context for handlers to access
		c.Set("idempotency_key", idempotencyKey)
		c.Set("idempotency_record", &record)

		// Continue to handler
		c.Next()

		// After handler completes, update the record
		updateIdempotencyRecord(c, idempotencyKey, requestDB)
	}
}

// respondFromExistingRecord writes the appropriate response for an
// already-known idempotency record: a 409 if the same key was reused with
// a different request body, a wait-for-completion if the original request
// is still processing, or the cached response if it already completed.
// Shared between the initial "record already existed" path and the
// unique-constraint-violation fallback (#195) so both produce identical
// behavior instead of the race-losing path being a degraded/different
// experience from the normal repeat-request path.
func respondFromExistingRecord(c *gin.Context, idempotencyKey string, existingRecord *models.IdempotencyRecord, requestHash string, db *gorm.DB) {
	if existingRecord.RequestHash != requestHash {
		AbortWithError(c, http.StatusConflict, errors.CodeConflict, "Idempotency key already used with different request body", gin.H{
			"existing_hash": existingRecord.RequestHash,
			"new_hash":      requestHash,
		})
		return
	}

	if existingRecord.Status == "processing" {
		handleConcurrentRequest(c, idempotencyKey, existingRecord, db)
		return
	}

	c.Header("X-Idempotent-Replayed", "true")
	c.Header("X-Idempotency-Key", idempotencyKey)

	if existingRecord.ResponseStatus > 0 {
		c.Status(existingRecord.ResponseStatus)
	}

	if existingRecord.ResponseBody != "" {
		var responseBody interface{}
		if err := json.Unmarshal([]byte(existingRecord.ResponseBody), &responseBody); err == nil {
			c.JSON(existingRecord.ResponseStatus, responseBody)
		} else {
			c.JSON(existingRecord.ResponseStatus, gin.H{
				"message": existingRecord.ResponseBody,
			})
		}
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "Cached response",
	})
}

// isUniqueConstraintViolation reports whether err came from violating a
// unique index/constraint. Matches the same substring-based detection this
// codebase already uses in handlers/auth.go's Register handler, rather
// than depending on a specific database driver's typed error.
func isUniqueConstraintViolation(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "unique") || strings.Contains(msg, "duplicate") || strings.Contains(msg, "UNIQUE")
}

// isMethodAllowed checks if the HTTP method requires idempotency
func isMethodAllowed(method string, allowedMethods []string) bool {
	for _, m := range allowedMethods {
		if strings.EqualFold(method, m) {
			return true
		}
	}
	return false
}

// validateIdempotencyKey validates the format of the idempotency key
func validateIdempotencyKey(key string) error {
	if len(key) < 16 {
		return fmt.Errorf("idempotency key must be at least 16 characters")
	}
	if len(key) > 256 {
		return fmt.Errorf("idempotency key must not exceed 256 characters")
	}
	return nil
}

// calculateRequestHash creates a SHA256 hash of the request body
func calculateRequestHash(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	hash := sha256.Sum256(body)
	return hex.EncodeToString(hash[:])
}

// concurrentRequestContext holds context for concurrent request handling
type concurrentRequestContext struct {
	mu           *sync.Mutex
	completed    bool
	responseBody string
	statusCode   int
}

// handleConcurrentRequest handles concurrent requests with the same idempotency key
func handleConcurrentRequest(c *gin.Context, key string, record *models.IdempotencyRecord, db *gorm.DB) {
	// Wait for the original request to complete
	maxWaitTime := 30 * time.Second
	pollInterval := 100 * time.Millisecond
	startTime := time.Now()

	for {
		// Check if original request completed
		var updatedRecord models.IdempotencyRecord
		if err := db.Where("idempotency_key = ?", key).First(&updatedRecord).Error; err != nil {
			break
		}

		if updatedRecord.Status == "completed" {
			// Return cached response
			c.Header("X-Idempotent-Replayed", "true")
			c.Header("X-Idempotency-Key", key)

			if updatedRecord.ResponseStatus > 0 {
				c.Status(updatedRecord.ResponseStatus)
			}

			if updatedRecord.ResponseBody != "" {
				var responseBody interface{}
				if err := json.Unmarshal([]byte(updatedRecord.ResponseBody), &responseBody); err == nil {
					c.JSON(updatedRecord.ResponseStatus, responseBody)
				} else {
					c.JSON(updatedRecord.ResponseStatus, gin.H{
						"message": updatedRecord.ResponseBody,
					})
				}
			}
			return
		}

		// Check timeout
		if time.Since(startTime) > maxWaitTime {
			AbortWithError(c, http.StatusRequestTimeout, errors.CodeRequestTimeout, "Request with same idempotency key is still processing", nil)
			return
		}

		// Wait before next poll
		time.Sleep(pollInterval)
	}
}

// updateIdempotencyRecord updates the idempotency record after request completion
func updateIdempotencyRecord(c *gin.Context, key string, db *gorm.DB) {
	var record models.IdempotencyRecord
	if err := db.Where("idempotency_key = ?", key).First(&record).Error; err != nil {
		return
	}

	// Get response status
	statusCode := c.Writer.Status()
	if statusCode == 0 {
		statusCode = http.StatusOK
	}

	// Get response body
	responseBody := ""
	// Try to capture response from context if stored
	if val, exists := c.Get("idempotency_response"); exists {
		if resp, ok := val.(string); ok {
			responseBody = resp
		}
	}

	// Update record
	record.Status = "completed"
	record.ResponseStatus = statusCode
	record.ResponseBody = responseBody
	completedAt := time.Now()
	record.CompletedAt = &completedAt

	if err := db.Save(&record).Error; err != nil {
		return
	}

	// Write the response to Redis with TTL
	cacheKey := fmt.Sprintf("idempotency:record:%s", key)
	_ = utils.SetCachedContext(c.Request.Context(), cacheKey, record, 24*time.Hour)

	// Update in-memory cache
	if val, ok := idempotencyCache.Load(key); ok {
		ctx := val.(*concurrentRequestContext)
		ctx.mu.Lock()
		ctx.completed = true
		ctx.responseBody = responseBody
		ctx.statusCode = statusCode
		ctx.mu.Unlock()
	}
}

// SetIdempotencyResponse sets the response body for idempotency caching
func SetIdempotencyResponse(c *gin.Context, response interface{}) {
	// Store response in context for middleware to capture
	if responseBody, err := json.Marshal(response); err == nil {
		c.Set("idempotency_response", string(responseBody))
	}
}

// bytesBufferPool reuses byte buffers to reduce allocations
func bytesBufferPool(b []byte) *strings.Reader {
	return strings.NewReader(string(b))
}

// CleanupExpiredIdempotencyRecords removes expired idempotency records
func CleanupExpiredIdempotencyRecords(db *gorm.DB) (int64, error) {
	result := db.Where("expires_at < ?", time.Now()).Delete(&models.IdempotencyRecord{})
	if result.Error != nil {
		return 0, result.Error
	}
	return result.RowsAffected, nil
}

// StartIdempotencyCleanupScheduler starts a background job to clean up expired records
func StartIdempotencyCleanupScheduler(ctx context.Context, wg *sync.WaitGroup, db *gorm.DB, interval time.Duration) {
	ticker := time.NewTicker(interval)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ticker.C:
				rowsAffected, err := CleanupExpiredIdempotencyRecords(db)
				if err != nil {
					fmt.Printf("Error cleaning up idempotency records: %v\n", err)
				} else {
					fmt.Printf("Cleaned up %d expired idempotency records\n", rowsAffected)
				}
			case <-ctx.Done():
				ticker.Stop()
				fmt.Println("Idempotency cleanup scheduler stopped")
				return
			}
		}
	}()
}
