package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestInstrumentRecordsStatusCode(t *testing.T) {
	route := "GET /test-forbidden"
	h := Instrument(route, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/x", nil))

	if got := testutil.ToFloat64(HTTPRequests.WithLabelValues("GET", route, "403")); got != 1 {
		t.Fatalf("403 counter = %v, want 1", got)
	}
}

func TestInstrumentDefaultsToStatus200(t *testing.T) {
	route := "GET /test-default"
	h := Instrument(route, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok")) // no explicit WriteHeader
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/x", nil))

	if got := testutil.ToFloat64(HTTPRequests.WithLabelValues("GET", route, "200")); got != 1 {
		t.Fatalf("200 counter = %v, want 1", got)
	}
}

func TestHandlerExposesSeries(t *testing.T) {
	AuthzDecisions.WithLabelValues("read", "environment", "allow").Inc()
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))

	body := rec.Body.String()
	for _, want := range []string{"authmesh_authz_decisions_total", "go_goroutines", "authmesh_audit_write_failures_total"} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output is missing %q", want)
		}
	}
}
