package auth

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestLegacySessionWorksUntilRevoked(t *testing.T) {
	w := newReviewWorld(t)
	legacy, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": w.userID, "iss": "togo", "guard": "api",
		"exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString(w.svc.secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.Verify(legacy); err != nil {
		t.Fatalf("legacy session before any epoch change: %v", err)
	}
	path := "/api/auth/admin/users/" + w.userID + "/sign-out-everywhere"
	if code, _ := apiBody(t, w, http.MethodPost, path, w.adminTok, "{}"); code != http.StatusOK {
		t.Fatalf("sign out: %d", code)
	}
	if _, err := w.svc.Verify(legacy); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("legacy session after revocation: %v", err)
	}
}

func TestSessionEpochAdminSignOutIsScoped(t *testing.T) {
	w := newReviewWorld(t)
	path := "/api/auth/admin/users/" + w.userID + "/sign-out-everywhere"
	if code, _ := apiBody(t, w, http.MethodPost, path, w.userTok, "{}"); code != http.StatusForbidden {
		t.Fatalf("ordinary user: %d", code)
	}
	if code, _ := apiBody(t, w, http.MethodPost, path, w.adminTok, "{}"); code != http.StatusOK {
		t.Fatalf("admin sign out: %d", code)
	}
	if _, err := w.svc.Verify(w.userTok); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("old token: %v", err)
	}
	if _, err := w.svc.Verify(w.adminTok); err != nil {
		t.Fatalf("unrelated admin: %v", err)
	}
	if _, err := w.svc.Verify(tokFor(t, w.svc, "bob@example.com")); err != nil {
		t.Fatalf("fresh user token: %v", err)
	}
}

func TestSessionEpochPasswordAndRoleChange(t *testing.T) {
	w := newReviewWorld(t)
	ctx := context.Background()
	challenge, err := w.svc.IssueLoginChallenge(w.userID)
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := apiBody(t, w, http.MethodPost, "/api/auth/change-password", w.userTok,
		`{"old_password":"`+pw+`","new_password":"different-test-password-2026"}`); code != http.StatusOK {
		t.Fatalf("change password: %d", code)
	}
	if _, err := w.svc.Verify(w.userTok); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("pre-change token: %v", err)
	}
	if _, err := w.svc.VerifyLoginChallenge(challenge); err == nil {
		t.Fatal("pre-change second factor challenge remains valid")
	}
	id, err := w.svc.Guard("").Auth.Attempt(ctx, "bob@example.com", "different-test-password-2026")
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := w.svc.IssueToken(*id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.Verify(fresh); err != nil {
		t.Fatal(err)
	}
	if err := w.svc.SetRoles(ctx, w.userID, []string{"agent"}); err != nil {
		t.Fatal(err)
	}
	if err := w.svc.SetRoles(ctx, w.userID, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.Verify(fresh); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("role change/reversal allowed old token: %v", err)
	}
	// A login that authenticated before an epoch change may finish signing,
	// but it must carry the old epoch rather than mint a fresh session.
	stale, err := w.svc.IssueToken(*id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.Verify(stale); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("in-flight stale login allowed: %v", err)
	}
}

func TestSessionEpochDisableAndEnable(t *testing.T) {
	w := newReviewWorld(t)
	ctx := context.Background()
	db, err := w.svc.k.SQL(ctx)
	if err != nil {
		t.Fatal(err)
	}
	set := func(disabled bool) {
		t.Helper()
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if err := w.svc.SetSessionDisabled(ctx, tx, w.userID, disabled); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	set(true)
	if _, err := w.svc.Verify(w.userTok); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("disabled session: %v", err)
	}
	if _, err := w.svc.Guard("").Auth.Attempt(ctx, "bob@example.com", pw); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("disabled login: %v", err)
	}
	set(false)
	if _, err := w.svc.Verify(w.userTok); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("re-enabling restored old session: %v", err)
	}
	if _, err := w.svc.Verify(tokFor(t, w.svc, "bob@example.com")); err != nil {
		t.Fatalf("fresh session after re-enabling: %v", err)
	}
}
