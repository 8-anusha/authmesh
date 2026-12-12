package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/your-username/authmesh/internal/metrics"
)

func TestSessionStoreOutageIsCounted(t *testing.T) {
	h := &Handler{sessions: brokenStore{}}
	protected := h.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	before := testutil.ToFloat64(metrics.SessionStoreErrors)
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: "x"})
	protected.ServeHTTP(httptest.NewRecorder(), r)

	if got := testutil.ToFloat64(metrics.SessionStoreErrors); got != before+1 {
		t.Fatalf("session store error counter = %v, want %v", got, before+1)
	}
}
