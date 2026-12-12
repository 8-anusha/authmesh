// Package metrics defines the Prometheus metrics AuthMesh exposes.
//
// Label rules: every label value must come from a small fixed set. Never put a
// user-controlled value (a URL path segment, a username) in a label, because each
// distinct value creates a new time series.
package metrics

import (
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var Registry = prometheus.NewRegistry()

var (
	HTTPRequests = promauto.With(Registry).NewCounterVec(prometheus.CounterOpts{
		Name: "authmesh_http_requests_total",
		Help: "HTTP requests by method, route pattern and status code.",
	}, []string{"method", "route", "code"})

	HTTPDuration = promauto.With(Registry).NewHistogramVec(prometheus.HistogramOpts{
		Name:    "authmesh_http_request_duration_seconds",
		Help:    "HTTP request latency by route pattern.",
		Buckets: prometheus.DefBuckets,
	}, []string{"route"})

	AuthzDecisions = promauto.With(Registry).NewCounterVec(prometheus.CounterOpts{
		Name: "authmesh_authz_decisions_total",
		Help: "Authorization decisions by action, resource type and outcome (allow, deny, error).",
	}, []string{"action", "resource_type", "outcome"})

	OPADuration = promauto.With(Registry).NewHistogram(prometheus.HistogramOpts{
		Name:    "authmesh_opa_request_duration_seconds",
		Help:    "Latency of authorization queries to OPA.",
		Buckets: []float64{.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2},
	})

	OPAErrors = promauto.With(Registry).NewCounter(prometheus.CounterOpts{
		Name: "authmesh_opa_errors_total",
		Help: "Authorization queries that failed (OPA unreachable or erroring). Each one denied a request.",
	})

	AuditWriteFailures = promauto.With(Registry).NewCounter(prometheus.CounterOpts{
		Name: "authmesh_audit_write_failures_total",
		Help: "Audit events that could not be written. Requests still succeed, so this is the alarm for audit gaps.",
	})

	SessionStoreErrors = promauto.With(Registry).NewCounter(prometheus.CounterOpts{
		Name: "authmesh_session_store_errors_total",
		Help: "Session lookups that failed because the session store was unavailable. Each one denied a request.",
	})

	SessionsRevoked = promauto.With(Registry).NewCounter(prometheus.CounterOpts{
		Name: "authmesh_sessions_revoked_total",
		Help: "Sessions deleted by user deactivation.",
	})
)

func init() {
	Registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
}

// Handler serves the metrics in Prometheus text format.
func Handler() http.Handler {
	return promhttp.HandlerFor(Registry, promhttp.HandlerOpts{})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

// Instrument records request count and latency. `route` must be the registered
// route pattern (e.g. "GET /api/resources/{env}"), not the raw URL path.
func Instrument(route string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		HTTPDuration.WithLabelValues(route).Observe(time.Since(start).Seconds())
		HTTPRequests.WithLabelValues(r.Method, route, strconv.Itoa(rec.status)).Inc()
	})
}
