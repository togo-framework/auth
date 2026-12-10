package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func staffOAuthFixture(t *testing.T) (*client, *Service, *staffOAuth, *rsa.PrivateKey) {
	return staffOAuthFixtureWith(t, StaffOAuthConfig{GoogleNativeClientIDs: []string{"staff-ios", "staff-android"}})
}

// staffOAuthFixtureWith takes the Google part of the config (natives, GoogleWebLogin); scope, client id, Apple and the membership check are the fixture's.
func staffOAuthFixtureWith(t *testing.T, g StaffOAuthConfig) (*client, *Service, *staffOAuth, *rsa.PrivateKey) {
	t.Helper()
	srv, s, _ := bootReview(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	o, err := s.newStaffOAuth(StaffOAuthConfig{
		Scope: "fixture", GoogleClientID: "staff-web", GoogleNativeClientIDs: g.GoogleNativeClientIDs, GoogleWebLogin: g.GoogleWebLogin,
		AppleAudience: "staff-bundle",
		Allowed: func(ctx context.Context, tx *sql.Tx, id string) (bool, error) {
			var active bool
			err := tx.QueryRowContext(ctx, "SELECT active FROM fixture_staff WHERE id = "+s.ph(1), id).Scan(&active)
			return active, err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []*oauthProvider{o.google, o.apple} {
		p.keys = map[string]any{"fixture-key": &key.PublicKey}
		p.expires = time.Now().Add(time.Hour)
	}
	o.mountRoutes()
	for _, stmt := range []string{
		"DROP TABLE IF EXISTS fixture_staff",
		"CREATE TABLE fixture_staff (id text PRIMARY KEY, active boolean NOT NULL)",
	} {
		if _, err := s.sqlDB().Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	return newClient(t, srv), s, o, key
}

func seedStaffOAuth(t *testing.T, s *Service, c *client, email string, active bool) string {
	t.Helper()
	register(t, c, email)
	id, err := s.FindByEmail(context.Background(), email)
	if err != nil || id == nil {
		t.Fatalf("no fixture user: %v", err)
	}
	if _, err := s.sqlDB().Exec("INSERT INTO fixture_staff VALUES ("+s.ph(1)+","+s.ph(2)+")", id.ID, active); err != nil {
		t.Fatal(err)
	}
	return id.ID
}

func signStaffOAuth(t *testing.T, key *rsa.PrivateKey, issuer, audience, subject, email string, extra jwt.MapClaims) string {
	t.Helper()
	now := time.Now()
	claims := jwt.MapClaims{
		"iss": issuer, "aud": audience, "sub": subject, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		"email": email, "email_verified": true, "jti": randomToken(),
	}
	for k, value := range extra {
		claims[k] = value
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = "fixture-key"
	signed, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestStaffOAuthGoogleOnlyLinksEligibleExistingUserAndPreservesEpoch(t *testing.T) {
	c, s, o, key := staffOAuthFixture(t)
	activeID := seedStaffOAuth(t, s, c, "active@gmail.com", true)
	seedStaffOAuth(t, s, c, "disabled@gmail.com", false)
	seedStaffOAuth(t, s, c, "external@example.test", true)
	path := "/api/auth/oauth/google"
	google := func(sub, email, azp string, extra jwt.MapClaims) string {
		claims := jwt.MapClaims{"azp": azp}
		for k, v := range extra {
			claims[k] = v
		}
		return signStaffOAuth(t, key, "https://accounts.google.com", "staff-web", sub, email, claims)
	}
	for label, token := range map[string]string{
		"unknown":            google("new", "unknown@gmail.com", "staff-android", nil),
		"inactive":           google("disabled", "disabled@gmail.com", "staff-android", nil),
		"customer audience":  google("customer", "active@gmail.com", "staff-android", jwt.MapClaims{"aud": "customer-web"}),
		"customer presenter": google("customer", "active@gmail.com", "customer-ios", nil),
		"missing presenter":  google("web", "active@gmail.com", "", nil),
		"external email":     google("external", "external@example.test", "staff-ios", nil),
		"unverified":         google("unverified", "active@gmail.com", "staff-android", jwt.MapClaims{"email_verified": false}),
	} {
		var got map[string]any
		if status := c.do(http.MethodPost, path, map[string]string{"idToken": token}, &got); status != 401 || got["error"] != "social_login_refused" {
			t.Errorf("%s: %d %#v", label, status, got)
		}
	}
	if found, err := s.FindByEmail(context.Background(), "unknown@gmail.com"); err != nil || found != nil {
		t.Fatal("login unexpectedly created a new account")
	}

	token := google("stable", "ACTIVE@gmail.com", "staff-android", nil)
	var session map[string]string
	if status := c.do(http.MethodPost, path, map[string]string{"idToken": token}, &session); status != 200 || session["token"] == "" {
		t.Fatalf("valid login: %d %#v", status, session)
	}
	if status := c.do(http.MethodPost, path, map[string]string{"idToken": token}, nil); status != 401 {
		t.Fatalf("ID token replay = %d", status)
	}
	if status := c.do(http.MethodPost, path, map[string]string{"idToken": google("other", "active@gmail.com", "staff-ios", nil)}, nil); status != 401 {
		t.Fatalf("second subject took over binding = %d", status)
	}
	if status := c.do(http.MethodPost, path, map[string]string{"idToken": google("stable", "", "staff-ios", nil)}, nil); status != 200 {
		t.Fatalf("bound subject without email = %d", status)
	}
	if err := o.transaction(context.Background(), func(tx *sql.Tx) error { return s.SetSessionDisabled(context.Background(), tx, activeID, true) }); err != nil {
		t.Fatal(err)
	}
	if status := c.withBearer(session["token"]).do(http.MethodGet, "/api/auth/me", nil, nil); status != 401 {
		t.Fatalf("disabled session = %d", status)
	}
	if status := c.do(http.MethodPost, path, map[string]string{"idToken": google("stable", "active@gmail.com", "staff-ios", nil)}, nil); status != 401 {
		t.Fatalf("disabled account resumed with provider = %d", status)
	}
}

func TestStaffOAuthAppleNativeNonceIsSingleUse(t *testing.T) {
	c, s, _, key := staffOAuthFixture(t)
	seedStaffOAuth(t, s, c, "apple@example.test", true)
	seedStaffOAuth(t, s, c, "relay@privaterelay.appleid.com", true)
	const apple = "/api/auth/oauth/apple"
	tokenFor := func(audience, subject, email, nonce string) string {
		return signStaffOAuth(t, key, "https://appleid.apple.com", audience, subject, email, jwt.MapClaims{"nonce": nonce})
	}
	post := func(token, nonce string, want int) {
		t.Helper()
		if status := c.do(http.MethodPost, apple, map[string]string{"idToken": token, "nonce": nonce}, nil); status != want {
			t.Fatalf("apple native status %d, want %d", status, want)
		}
	}
	fake := strings.Repeat("a", 64)
	post(tokenFor("staff-bundle", "apple-user", "apple@example.test", fake), fake, 401)
	var challenge map[string]string
	if status := c.do(http.MethodPost, apple+"/nonce", map[string]string{}, &challenge); status != 200 {
		t.Fatalf("issue Apple nonce = %d", status)
	}
	nonce := challenge["nonce"]
	post(tokenFor("staff-bundle", "relay-user", "relay@privaterelay.appleid.com", nonce), nonce, 401)
	post(tokenFor("staff-browser", "apple-user", "apple@example.test", nonce), nonce, 401)
	post(tokenFor("staff-bundle", "apple-user", "apple@example.test", staffOAuthDigest(nonce)), nonce, 200)
	post(tokenFor("staff-bundle", "apple-user", "apple@example.test", nonce), nonce, 401)

}

func TestStaffOAuthDoesNotBypassSecondFactor(t *testing.T) {
	c, s, _, key := staffOAuthFixture(t)
	id := seedStaffOAuth(t, s, c, "mfa@gmail.com", true)
	if _, err := s.sqlDB().Exec("INSERT INTO auth_totp (subject, secret, enabled) VALUES ("+s.ph(1)+","+s.ph(2)+","+s.ph(3)+")", id, "unused", "true"); err != nil {
		t.Fatal(err)
	}
	token := signStaffOAuth(t, key, "https://accounts.google.com", "staff-web", "mfa-user", "mfa@gmail.com", jwt.MapClaims{"azp": "staff-ios"})
	var challenge map[string]json.RawMessage
	if status := c.do(http.MethodPost, "/api/auth/oauth/google", map[string]string{"idToken": token}, &challenge); status != 200 ||
		string(challenge["mfa_required"]) != "true" || len(challenge["challenge"]) == 0 || challenge["token"] != nil {
		t.Fatalf("MFA status %d %v", status, challenge)
	}
}

func TestStaffOAuthDisabledMountDoesNotCreateOAuthTables(t *testing.T) {
	srv, s, _ := bootReview(t)
	if err := s.MountStaffOAuth(StaffOAuthConfig{Scope: "off", Allowed: func(context.Context, *sql.Tx, string) (bool, error) { return false, nil }}); err != nil {
		t.Fatal(err)
	}
	c := newClient(t, srv)
	var out struct{ Google, Apple bool }
	if status := c.do(http.MethodGet, "/api/auth/providers", nil, &out); status != 200 || out.Google || out.Apple {
		t.Fatalf("disabled providers: %d %+v", status, out)
	}
	if _, err := s.sqlDB().Exec("SELECT 1 FROM auth_staff_oauth_links"); err == nil {
		t.Fatal("disabled providers created the link table")
	}
	if status := c.do(http.MethodPost, "/api/auth/oauth/apple/nonce", map[string]string{}, nil); status != 401 {
		t.Fatalf("disabled Apple = %d", status)
	}
}

// The browser's Google Identity Services token (audience and authorized party are the web client) is refused unless the application opts in with GoogleWebLogin.
func TestStaffOAuthWebTokenNeedsTheOptIn(t *testing.T) {
	web := func(t *testing.T, key *rsa.PrivateKey, email string) string {
		return signStaffOAuth(t, key, "https://accounts.google.com", "staff-web", "web-"+email, email, jwt.MapClaims{"azp": "staff-web"})
	}
	t.Run("off: refused, and a web-only config is not even configured", func(t *testing.T) {
		c, s, _, key := staffOAuthFixture(t)
		seedStaffOAuth(t, s, c, "web@gmail.com", true)
		var got map[string]any
		if status := c.do(http.MethodPost, "/api/auth/oauth/google", map[string]string{"idToken": web(t, key, "web@gmail.com")}, &got); status != 401 || got["error"] != "social_login_refused" {
			t.Fatalf("web token without opt-in = %d %v", status, got)
		}
		var native struct{ Google, GoogleWeb bool }
		if status := c.do(http.MethodGet, "/api/auth/providers", nil, &native); status != 200 || !native.Google || native.GoogleWeb {
			t.Fatalf("native-only providers must not offer the web button: %d %+v", status, native)
		}
		c2, _, o2, _ := staffOAuthFixtureWith(t, StaffOAuthConfig{})
		var p struct{ Google, GoogleWeb bool }
		if status := c2.do(http.MethodGet, "/api/auth/providers", nil, &p); status != 200 || p.Google || p.GoogleWeb || o2.google.Configured() {
			t.Fatalf("a web client with neither natives nor opt-in must stay unconfigured: %d %+v", status, p)
		}
	})
	t.Run("on: only an existing active staff account with a verified e-mail gets in", func(t *testing.T) {
		c, s, _, key := staffOAuthFixtureWith(t, StaffOAuthConfig{GoogleWebLogin: true})
		seedStaffOAuth(t, s, c, "web@gmail.com", true)
		seedStaffOAuth(t, s, c, "off@gmail.com", false)
		var p struct {
			Google, GoogleWeb bool
			GoogleClientID    string `json:"googleClientId"`
		}
		if status := c.do(http.MethodGet, "/api/auth/providers", nil, &p); status != 200 || !p.Google || !p.GoogleWeb || p.GoogleClientID != "staff-web" {
			t.Fatalf("providers = %d %+v", status, p)
		}
		for label, token := range map[string]string{
			"unknown e-mail":                web(t, key, "stranger@gmail.com"),
			"inactive staff":                web(t, key, "off@gmail.com"),
			"unverified e-mail":             signStaffOAuth(t, key, "https://accounts.google.com", "staff-web", "u", "web@gmail.com", jwt.MapClaims{"azp": "staff-web", "email_verified": false}),
			"another web client":            signStaffOAuth(t, key, "https://accounts.google.com", "customer-web", "c", "web@gmail.com", jwt.MapClaims{"azp": "customer-web"}),
			"web audience, other presenter": signStaffOAuth(t, key, "https://accounts.google.com", "staff-web", "p", "web@gmail.com", jwt.MapClaims{"azp": "customer-web"}),
		} {
			var got map[string]any
			if status := c.do(http.MethodPost, "/api/auth/oauth/google", map[string]string{"idToken": token}, &got); status != 401 || got["error"] != "social_login_refused" {
				t.Errorf("%s: %d %v", label, status, got)
			}
		}
		if found, err := s.FindByEmail(context.Background(), "stranger@gmail.com"); err != nil || found != nil {
			t.Fatal("a web login created an account")
		}
		var session map[string]string
		if status := c.do(http.MethodPost, "/api/auth/oauth/google", map[string]string{"idToken": web(t, key, "web@gmail.com")}, &session); status != 200 || session["token"] == "" {
			t.Fatalf("existing staff web login = %d %v", status, session)
		}
	})
	t.Run("on: the second factor is still required", func(t *testing.T) {
		c, s, _, key := staffOAuthFixtureWith(t, StaffOAuthConfig{GoogleWebLogin: true})
		id := seedStaffOAuth(t, s, c, "mfaweb@gmail.com", true)
		if _, err := s.sqlDB().Exec("INSERT INTO auth_totp (subject, secret, enabled) VALUES ("+s.ph(1)+","+s.ph(2)+","+s.ph(3)+")", id, "unused", "true"); err != nil {
			t.Fatal(err)
		}
		var challenge map[string]json.RawMessage
		if status := c.do(http.MethodPost, "/api/auth/oauth/google", map[string]string{"idToken": web(t, key, "mfaweb@gmail.com")}, &challenge); status != 200 ||
			string(challenge["mfa_required"]) != "true" || len(challenge["challenge"]) == 0 || challenge["token"] != nil {
			t.Fatalf("MFA status %d %v", status, challenge)
		}
	})
}
