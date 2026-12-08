package authz

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/your-username/authmesh/internal/auth"
)

func fakeOPA(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/data/authmesh/authz/allow" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
}

func TestAllowed(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		body    string
		want    bool
		wantErr bool
	}{
		{"allow", 200, `{"result":true}`, true, false},
		{"deny", 200, `{"result":false}`, false, false},
		{"undefined result denies", 200, `{}`, false, false},
		{"server error fails closed", 500, `boom`, false, true},
		{"garbage fails closed", 200, `not json`, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := fakeOPA(t, tc.status, tc.body)
			defer srv.Close()
			got, err := NewClient(srv.URL).Allowed(context.Background(), Input{})
			if got != tc.want || (err != nil) != tc.wantErr {
				t.Fatalf("got (%v, %v), want (%v, err=%v)", got, err, tc.want, tc.wantErr)
			}
		})
	}
}

func TestMiddlewareFailsClosedWhenOPADown(t *testing.T) {
	srv := fakeOPA(t, 200, `{"result":true}`)
	url := srv.URL
	srv.Close() // OPA is now unreachable

	called := false
	h := NewClient(url).Require("read", func(*http.Request) Resource { return Resource{Environment: "development"} })(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }),
	)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(auth.WithUser(req.Context(), auth.User{Username: "alice", Active: true}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if called {
		t.Fatal("handler ran even though OPA was down: authorization did not fail closed")
	}
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
}

func TestMiddlewareForbiddenAndAllowed(t *testing.T) {
	for _, tc := range []struct {
		body string
		want int
	}{{`{"result":false}`, 403}, {`{"result":true}`, 200}} {
		srv := fakeOPA(t, 200, tc.body)
		h := NewClient(srv.URL).Require("read", func(*http.Request) Resource { return Resource{} })(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }),
		)
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req = req.WithContext(auth.WithUser(req.Context(), auth.User{Username: "x"}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		srv.Close()
		if rec.Code != tc.want {
			t.Errorf("body %s: status = %d, want %d", tc.body, rec.Code, tc.want)
		}
	}
}

func TestMiddlewareRequiresUser(t *testing.T) {
	h := NewClient("http://127.0.0.1:1").Require("read", func(*http.Request) Resource { return Resource{} })(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Fatal("must not run") }),
	)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}
