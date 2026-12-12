package users

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/your-username/authmesh/internal/auth"
	"github.com/your-username/authmesh/internal/keycloak"
)

type enabledCall struct {
	id string
	v  bool
}

type fakeDir struct {
	setErr  error
	enabled []enabledCall
	logouts []string
	created keycloak.NewUser
}

func (f *fakeDir) ListUsers(context.Context, string) ([]keycloak.User, error) {
	return []keycloak.User{{ID: "u1", Username: "alice", Enabled: true}}, nil
}
func (f *fakeDir) CreateUser(_ context.Context, nu keycloak.NewUser) (string, error) {
	f.created = nu
	return "new-id", nil
}
func (f *fakeDir) SetEnabled(_ context.Context, id string, v bool) error {
	if f.setErr != nil {
		return f.setErr
	}
	f.enabled = append(f.enabled, enabledCall{id, v})
	return nil
}
func (f *fakeDir) LogoutUser(_ context.Context, id string) error {
	f.logouts = append(f.logouts, id)
	return nil
}

type fakeSessions struct {
	revoked []string
	err     error
}

func (f *fakeSessions) RevokeUser(_ context.Context, sub string) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	f.revoked = append(f.revoked, sub)
	return 2, nil
}

func req(method, target, body, targetID string) *http.Request {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if targetID != "" {
		r.SetPathValue("id", targetID)
	}
	return r.WithContext(auth.WithUser(r.Context(), auth.User{Subject: "admin-id", Username: "bob", Active: true}))
}

func TestDeactivateDisablesLogsOutAndRevokes(t *testing.T) {
	d, s := &fakeDir{}, &fakeSessions{}
	h := &Handler{Dir: d, Sessions: s}
	rec := httptest.NewRecorder()
	h.Deactivate(rec, req(http.MethodPost, "/x", "", "target"))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	if len(d.enabled) != 1 || d.enabled[0] != (enabledCall{"target", false}) {
		t.Fatalf("user not disabled: %+v", d.enabled)
	}
	if len(d.logouts) != 1 || d.logouts[0] != "target" {
		t.Fatalf("keycloak sessions not ended: %+v", d.logouts)
	}
	if len(s.revoked) != 1 || s.revoked[0] != "target" {
		t.Fatalf("local sessions not revoked: %+v", s.revoked)
	}
}

func TestDeactivateSelfRejected(t *testing.T) {
	d, s := &fakeDir{}, &fakeSessions{}
	h := &Handler{Dir: d, Sessions: s}
	rec := httptest.NewRecorder()
	h.Deactivate(rec, req(http.MethodPost, "/x", "", "admin-id"))

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if len(d.enabled) != 0 || len(s.revoked) != 0 {
		t.Fatal("self-deactivation must change nothing")
	}
}

func TestDeactivateKeycloakFailureDoesNotRevoke(t *testing.T) {
	d := &fakeDir{setErr: &keycloak.APIError{Status: 500, Body: "boom"}}
	s := &fakeSessions{}
	h := &Handler{Dir: d, Sessions: s}
	rec := httptest.NewRecorder()
	h.Deactivate(rec, req(http.MethodPost, "/x", "", "target"))

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
	if len(s.revoked) != 0 {
		t.Fatal("sessions revoked even though the user was not disabled")
	}
}

func TestActivateDoesNotRevoke(t *testing.T) {
	d, s := &fakeDir{}, &fakeSessions{}
	h := &Handler{Dir: d, Sessions: s}
	rec := httptest.NewRecorder()
	h.Activate(rec, req(http.MethodPost, "/x", "", "target"))

	if rec.Code != http.StatusOK || len(d.enabled) != 1 || !d.enabled[0].v {
		t.Fatalf("activate failed: %d %+v", rec.Code, d.enabled)
	}
	if len(s.revoked) != 0 || len(d.logouts) != 0 {
		t.Fatal("activate must not revoke or log out")
	}
}

func TestCreateValidation(t *testing.T) {
	h := &Handler{Dir: &fakeDir{}, Sessions: &fakeSessions{}}
	for _, body := range []string{
		`{"username":"x"}`,                        // no password
		`{"username":"","password":"longenough"}`, // no username
		`{"username":"x","password":"short"}`,     // weak password
		`not json`,
		`{"username":"x","password":"longenough","surprise":1}`, // unknown field
	} {
		rec := httptest.NewRecorder()
		h.Create(rec, req(http.MethodPost, "/x", body, ""))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("body %q: status = %d, want 400", body, rec.Code)
		}
	}
}

func TestCreateSuccess(t *testing.T) {
	d := &fakeDir{}
	h := &Handler{Dir: d, Sessions: &fakeSessions{}}
	rec := httptest.NewRecorder()
	h.Create(rec, req(http.MethodPost, "/x",
		`{"username":"erin","password":"longenough","roles":["developer"],"groups":["engineering"]}`, ""))

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	if d.created.Username != "erin" || len(d.created.Roles) != 1 || len(d.created.Groups) != 1 {
		t.Fatalf("unexpected create input: %+v", d.created)
	}
}

func TestDeactivateReportsFailedSessionRevocation(t *testing.T) {
	a := &fakeAudit{}
	d := &fakeDir{}
	h := &Handler{Dir: d, Sessions: &fakeSessions{err: errors.New("db down")}, Audit: a}
	rec := httptest.NewRecorder()
	h.Deactivate(rec, req(http.MethodPost, "/x", "", "target"))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500: a user whose sessions could not be revoked must not be reported as deactivated", rec.Code)
	}
	if len(d.enabled) != 1 {
		t.Fatal("user should still have been disabled in Keycloak")
	}
	if len(a.events) != 1 || a.events[0].Outcome != "failure" {
		t.Fatalf("expected one failure event, got %+v", a.events)
	}
}
