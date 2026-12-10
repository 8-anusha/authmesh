package audit

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fakeLister struct {
	got  Filter
	recs []Record
	err  error
}

func (f *fakeLister) List(_ context.Context, flt Filter) ([]Record, error) {
	f.got = flt
	return f.recs, f.err
}

func TestListHandlerParsesFilters(t *testing.T) {
	l := &fakeLister{}
	rec := httptest.NewRecorder()
	ListHandler(l)(rec, httptest.NewRequest(http.MethodGet, "/?limit=25&type=authz.decision&actor=alice&outcome=deny", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	want := Filter{Limit: 25, Type: "authz.decision", Actor: "alice", Outcome: "deny"}
	if l.got != want {
		t.Fatalf("filter = %+v, want %+v", l.got, want)
	}
}

func TestListHandlerEmptyIsArrayNotNull(t *testing.T) {
	rec := httptest.NewRecorder()
	ListHandler(&fakeLister{})(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if got := strings.TrimSpace(rec.Body.String()); got != "[]" {
		t.Fatalf("body = %q, want []", got)
	}
}

func TestListHandlerStoreErrorIs503(t *testing.T) {
	rec := httptest.NewRecorder()
	ListHandler(&fakeLister{err: errors.New("db down")})(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
}
