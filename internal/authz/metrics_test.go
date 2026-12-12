package authz

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/your-username/authmesh/internal/metrics"
)

func TestDecisionsAreCounted(t *testing.T) {
	srv := fakeOPA(t, 200, `{"result":false}`)
	defer srv.Close()

	c := NewClient(srv.URL)
	before := testutil.ToFloat64(metrics.AuthzDecisions.WithLabelValues("read", "environment", "deny"))
	var status int
	run(c, &status)

	after := testutil.ToFloat64(metrics.AuthzDecisions.WithLabelValues("read", "environment", "deny"))
	if after != before+1 {
		t.Fatalf("deny counter went from %v to %v, want +1", before, after)
	}
}

func TestOPAFailureIsCountedAndDenied(t *testing.T) {
	srv := fakeOPA(t, 200, `{"result":true}`)
	url := srv.URL
	srv.Close() // OPA down

	c := NewClient(url)
	errBefore := testutil.ToFloat64(metrics.OPAErrors)
	outBefore := testutil.ToFloat64(metrics.AuthzDecisions.WithLabelValues("read", "environment", "error"))
	var status int
	run(c, &status)

	if status != 503 {
		t.Fatalf("status = %d, want 503", status)
	}
	if got := testutil.ToFloat64(metrics.OPAErrors); got != errBefore+1 {
		t.Fatalf("opa error counter = %v, want %v", got, errBefore+1)
	}
	if got := testutil.ToFloat64(metrics.AuthzDecisions.WithLabelValues("read", "environment", "error")); got != outBefore+1 {
		t.Fatalf("error-outcome counter = %v, want %v", got, outBefore+1)
	}
}
