package users

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/your-username/authmesh/internal/audit"
	"github.com/your-username/authmesh/internal/keycloak"
)

type fakeAudit struct {
	events []audit.Event
	err    error
}

func (f *fakeAudit) Record(_ context.Context, e audit.Event) error {
	f.events = append(f.events, e)
	return f.err
}

func TestDeactivateIsAudited(t *testing.T) {
	a := &fakeAudit{}
	h := &Handler{Dir: &fakeDir{}, Sessions: &fakeSessions{}, Audit: a}
	h.Deactivate(httptest.NewRecorder(), req(http.MethodPost, "/x", "", "target"))

	if len(a.events) != 1 {
		t.Fatalf("got %d events, want 1", len(a.events))
	}
	e := a.events[0]
	if e.Type != "user.deactivate" || e.Outcome != "success" || e.Resource != "target" ||
		e.ActorUsername != "bob" || e.ActorSub != "admin-id" || e.ResourceType != "user" {
		t.Fatalf("unexpected event: %+v", e)
	}
	if e.Detail["sessions_revoked"] != 2 {
		t.Fatalf("sessions_revoked missing from detail: %+v", e.Detail)
	}
}

func TestFailedDeactivateIsAuditedAsFailure(t *testing.T) {
	a := &fakeAudit{}
	d := &fakeDir{setErr: &keycloak.APIError{Status: 500, Body: "boom"}}
	h := &Handler{Dir: d, Sessions: &fakeSessions{}, Audit: a}
	h.Deactivate(httptest.NewRecorder(), req(http.MethodPost, "/x", "", "target"))

	if len(a.events) != 1 || a.events[0].Outcome != "failure" {
		t.Fatalf("expected one failure event, got %+v", a.events)
	}
}

func TestSelfDeactivateAttemptIsAudited(t *testing.T) {
	a := &fakeAudit{}
	h := &Handler{Dir: &fakeDir{}, Sessions: &fakeSessions{}, Audit: a}
	h.Deactivate(httptest.NewRecorder(), req(http.MethodPost, "/x", "", "admin-id"))

	if len(a.events) != 1 || a.events[0].Outcome != "failure" {
		t.Fatalf("expected one failure event, got %+v", a.events)
	}
}

func TestAuditOutageDoesNotBreakDeactivation(t *testing.T) {
	a := &fakeAudit{err: errors.New("db down")}
	s := &fakeSessions{}
	h := &Handler{Dir: &fakeDir{}, Sessions: s, Audit: a}
	rec := httptest.NewRecorder()
	h.Deactivate(rec, req(http.MethodPost, "/x", "", "target"))

	if rec.Code != http.StatusOK || len(s.revoked) != 1 {
		t.Fatalf("deactivation must still complete: status %d, revoked %v", rec.Code, s.revoked)
	}
}

func TestCreateIsAuditedWithoutPassword(t *testing.T) {
	a := &fakeAudit{}
	h := &Handler{Dir: &fakeDir{}, Sessions: &fakeSessions{}, Audit: a}
	h.Create(httptest.NewRecorder(), req(http.MethodPost, "/x",
		`{"username":"erin","password":"supersecret1","roles":["developer"]}`, ""))

	if len(a.events) != 1 {
		t.Fatalf("got %d events, want 1", len(a.events))
	}
	e := a.events[0]
	if e.Type != "user.create" || e.Outcome != "success" || e.Resource != "new-id" {
		t.Fatalf("unexpected event: %+v", e)
	}
	for k, v := range e.Detail {
		if s, ok := v.(string); ok && s == "supersecret1" {
			t.Fatalf("password leaked into audit detail key %q", k)
		}
	}
}
