package management

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/buildinfo"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/fleet"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	log "github.com/sirupsen/logrus"
)

const (
	defaultFleetLogLimit = 500
	maxFleetLogLimit     = 5000
)

// fleetStore is a token store backed by the shared object store.
type fleetStore interface {
	fleet.Store
	Fleet() *fleet.Local
}

// fleetService returns the fleet query service, or nil with no error when no object store is configured.
func (h *Handler) fleetService() (*fleet.Service, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fleet != nil {
		return h.fleet, nil
	}
	store, ok := h.tokenStore.(fleetStore)
	if !ok {
		return nil, nil
	}
	host, err := util.InstanceHostName()
	if err != nil {
		return nil, err
	}
	h.fleet = fleet.NewService(fleet.Config{Store: store, Local: store.Fleet(), Host: host, Version: buildinfo.Version})
	return h.fleet, nil
}

// GetFleetInstances reports the state of every instance.
func (h *Handler) GetFleetInstances(c *gin.Context) {
	service, err := h.fleetService()
	if err != nil {
		fleetError(c, err)
		return
	}
	if service == nil {
		c.JSON(http.StatusOK, fleet.Instances{Instances: []fleet.Instance{}, Errors: []string{}})
		return
	}
	result, err := service.Instances(c.Request.Context())
	if err != nil {
		fleetError(c, err)
		return
	}
	c.JSON(http.StatusOK, result)
}

// GetFleetActivity reports usage over a window, by instance and in total.
func (h *Handler) GetFleetActivity(c *gin.Context) {
	host, window, ok := fleetQuery(c, 24*time.Hour)
	if !ok {
		return
	}
	service, err := h.fleetService()
	if err != nil {
		fleetError(c, err)
		return
	}
	if service == nil {
		c.JSON(http.StatusOK, fleet.Activity{Usage: fleet.Usage{Buckets: []fleet.Bucket{}, Models: []fleet.ModelUsage{}}, Instances: []fleet.InstanceActivity{}, Errors: []string{}})
		return
	}
	result, err := service.Activity(c.Request.Context(), host, window)
	if err != nil {
		fleetError(c, err)
		return
	}
	c.JSON(http.StatusOK, result)
}

// GetFleetLogs returns application log entries of one or every instance.
func (h *Handler) GetFleetLogs(c *gin.Context) {
	host, window, ok := fleetQuery(c, time.Hour)
	if !ok {
		return
	}
	limit := defaultFleetLogLimit
	if raw := c.Query("limit"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > maxFleetLogLimit {
			c.JSON(http.StatusBadRequest, gin.H{"error": "limit must be between 1 and " + strconv.Itoa(maxFleetLogLimit)})
			return
		}
		limit = value
	}
	service, err := h.fleetService()
	if err != nil {
		fleetError(c, err)
		return
	}
	if service == nil {
		c.JSON(http.StatusOK, fleet.Logs{Instances: []fleet.LogInstance{}, Entries: []fleet.LogEntry{}, Errors: []string{}})
		return
	}
	result, err := service.Logs(c.Request.Context(), fleet.LogQuery{Host: host, Window: window, Limit: limit, Filter: c.Query("q"), After: c.Query("after")})
	if errors.Is(err, fleet.ErrCursor) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid cursor"})
		return
	}
	if err != nil {
		fleetError(c, err)
		return
	}
	c.JSON(http.StatusOK, result)
}

// fleetQuery reads the host and since parameters, answering the request itself when they are invalid. An empty host means every instance.
func fleetQuery(c *gin.Context, defaultWindow time.Duration) (string, time.Duration, bool) {
	host := c.Query("host")
	if host == "all" {
		host = ""
	}
	// The name becomes part of an object key.
	if strings.ContainsAny(host, "/\\") || host == "." || host == ".." {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid host"})
		return "", 0, false
	}
	window := defaultWindow
	if raw := c.Query("since"); raw != "" {
		parsed, err := parseWindow(raw)
		if err != nil || parsed <= 0 || parsed > fleet.MaxWindow {
			c.JSON(http.StatusBadRequest, gin.H{"error": "since must be a duration such as 30m, 24h or 7d, no longer than 7d"})
			return "", 0, false
		}
		window = parsed
	}
	return host, window, true
}

// parseWindow parses a Go duration, or a whole number of days written as "7d".
func parseWindow(raw string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(raw, "d"); ok {
		value, err := strconv.ParseUint(days, 10, 16)
		return time.Duration(value) * 24 * time.Hour, err
	}
	return time.ParseDuration(raw)
}

func fleetError(c *gin.Context, err error) {
	log.Warnf("management: fleet query: %v", err)
	c.JSON(http.StatusBadGateway, gin.H{"error": "shared object store query failed"})
}
