package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

// StaffOAuthConfig enables providers for a single application. Scope separates
// account bindings and one-time challenges in deployments with a shared users table.
type StaffOAuthConfig struct {
	Scope                 string
	GoogleClientID        string
	GoogleNativeClientIDs []string
	// GoogleWebLogin also accepts the ID token that the browser gets from Google Identity Services for GoogleClientID
	// (audience and authorized party are both that web client). Off by default: without it only native presenters
	// (GoogleNativeClientIDs) are accepted, as before. Everything else is unchanged: verified e-mail, an existing
	// account, the application's Allowed check and the second factor.
	GoogleWebLogin bool
	AppleAudience         string
	// Allowed checks the application's current staff membership in the same
	// transaction as the account link. It must refuse missing/inactive profiles.
	Allowed func(context.Context, *sql.Tx, string) (bool, error)
}

type staffOAuth struct {
	service       *Service
	config        StaffOAuthConfig
	google, apple *oauthProvider
}

// MountStaffOAuth mounts opt-in staff endpoints. Empty audiences disable each
// provider. The password sign-in remains available and account creation is never used.
func (s *Service) MountStaffOAuth(cfg StaffOAuthConfig) error {
	o, err := s.newStaffOAuth(cfg)
	if err != nil {
		return err
	}
	o.mountRoutes()
	return nil
}

func (s *Service) newStaffOAuth(cfg StaffOAuthConfig) (*staffOAuth, error) {
	if cfg.Scope == "" || cfg.Allowed == nil || s.driver() != "base" {
		return nil, errors.New("invalid staff OAuth configuration")
	}
	o := &staffOAuth{
		service: s, config: cfg,
		google: googleProvider(func() []string { return staffOAuthAudience(cfg.GoogleClientID) }),
		apple:  appleProvider(func() []string { return staffOAuthAudience(cfg.AppleAudience) }),
	}
	natives := make([]string, 0, len(cfg.GoogleNativeClientIDs))
	for _, clientID := range cfg.GoogleNativeClientIDs {
		if id := strings.TrimSpace(clientID); id != "" && id != cfg.GoogleClientID {
			natives = append(natives, id)
		}
	}
	o.google.Audiences = func() []string {
		if cfg.GoogleClientID == "" || (len(natives) == 0 && !cfg.GoogleWebLogin) {
			return nil
		}
		return append([]string{cfg.GoogleClientID}, natives...)
	}
	o.google.presentation = func(aud, azp string) bool {
		if aud == cfg.GoogleClientID {
			return oaContains(natives, azp) || (cfg.GoogleWebLogin && azp == cfg.GoogleClientID)
		}
		return azp == "" || oaContains(natives, azp)
	}
	if o.google.Configured() || o.apple.Configured() {
		if err := o.ensureSchema(context.Background()); err != nil {
			return nil, err
		}
	}
	return o, nil
}

func (o *staffOAuth) mountRoutes() {
	s := o.service
	r := s.k.Router
	limit := newRateLimiter(20, 5*time.Minute).limit
	r.Get("/api/auth/providers", o.providers)
	r.With(s.csrfGuard).Post("/api/auth/oauth/apple/nonce", limit(o.appleNonce))
	r.With(s.csrfGuard).Post("/api/auth/oauth/apple", limit(o.login(o.apple)))
	r.With(s.csrfGuard).Post("/api/auth/oauth/google", limit(o.login(o.google)))
}

func staffOAuthAudience(value string) []string {
	if value = strings.TrimSpace(value); value != "" {
		return []string{value}
	}
	return nil
}

func (o *staffOAuth) ensureSchema(ctx context.Context) error {
	db, err := o.service.k.SQL(ctx)
	if err != nil {
		return err
	}
	for _, query := range []string{
		`CREATE TABLE IF NOT EXISTS auth_staff_oauth_links (
			scope text NOT NULL, provider text NOT NULL, subject text NOT NULL,
			user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			PRIMARY KEY (scope, provider, subject), UNIQUE (scope, provider, user_id)
		)`,
		`CREATE TABLE IF NOT EXISTS auth_staff_oauth_tickets (
			scope text NOT NULL, kind text NOT NULL, digest text NOT NULL, expires bigint NOT NULL,
			PRIMARY KEY (scope, kind, digest)
		)`,
		`CREATE INDEX IF NOT EXISTS auth_staff_oauth_tickets_expiry ON auth_staff_oauth_tickets (expires)`,
	} {
		if _, err := db.ExecContext(ctx, query); err != nil {
			return err
		}
	}
	return nil
}

func (o *staffOAuth) providers(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"google": o.google.Configured(), "apple": o.apple.Configured(),
		"googleClientId": o.config.GoogleClientID,
		// googleWeb: the browser button may be shown (GoogleWebLogin is on and the web client is configured); google alone may mean native presenters only
		"googleWeb": o.config.GoogleWebLogin && o.google.Configured(),
	})
}

func staffOAuthRefuse(w http.ResponseWriter) {
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "social_login_refused"})
}

func staffOAuthDigest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func (o *staffOAuth) appleNonce(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !o.apple.Configured() {
		staffOAuthRefuse(w)
		return
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		staffOAuthRefuse(w)
		return
	}
	nonce := hex.EncodeToString(raw[:])
	if err := o.transaction(r.Context(), func(tx *sql.Tx) error {
		return o.insertTicket(r.Context(), tx, "apple-nonce", staffOAuthDigest(nonce), time.Now().Add(5*time.Minute))
	}); err != nil {
		staffOAuthRefuse(w)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"nonce": nonce})
}

func (o *staffOAuth) insertTicket(ctx context.Context, tx *sql.Tx, kind, digest string, expires time.Time) error {
	s := o.service
	//#nosec G202 -- only dialect placeholders are interpolated.
	_, err := tx.ExecContext(ctx, "DELETE FROM auth_staff_oauth_tickets WHERE expires <= "+s.ph(1), time.Now().Unix())
	if err != nil {
		return err
	}
	//#nosec G202 -- only dialect placeholders are interpolated.
	_, err = tx.ExecContext(ctx, "INSERT INTO auth_staff_oauth_tickets (scope, kind, digest, expires) VALUES ("+
		s.ph(1)+","+s.ph(2)+","+s.ph(3)+","+s.ph(4)+")", o.config.Scope, kind, digest, expires.Unix())
	return err
}

func (o *staffOAuth) login(p *oauthProvider) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		var body struct {
			IDToken string `json:"idToken"`
			Nonce   string `json:"nonce"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		if !p.Configured() || dec.Decode(&body) != nil || dec.Decode(new(any)) != io.EOF ||
			(p.Name == "APPLE" && len(body.Nonce) != 64) || (p.Name == "GOOGLE" && body.Nonce != "") {
			staffOAuthRefuse(w)
			return
		}
		c, err := p.Verify(r.Context(), body.IDToken, body.Nonce)
		if err != nil {
			staffOAuthRefuse(w)
			return
		}
		o.finishLogin(w, r, p.Name, c, staffOAuthDigest(body.IDToken), body.Nonce)
	}
}

func (o *staffOAuth) finishLogin(w http.ResponseWriter, r *http.Request, provider string, claims *idClaims, digest, nonce string) {
	id, mfa, err := o.resolve(r.Context(), provider, claims, digest, nonce)
	if err != nil {
		staffOAuthRefuse(w)
		return
	}
	if mfa || o.service.SecondFactorRequired(r.Context(), id.ID) {
		challenge, err := o.service.issueLoginChallenge(id.ID, id.sessionVersion)
		if err != nil {
			staffOAuthRefuse(w)
			return
		}
		o.service.fire(r.Context(), EventLoginChallenged, map[string]string{"user_id": id.ID})
		writeJSON(w, http.StatusOK, map[string]any{"mfa_required": true, "challenge": challenge})
		return
	}
	token, err := o.service.IssueSession(w, *id)
	if err != nil {
		staffOAuthRefuse(w)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "user": id})
}

func staffOAuthCanLink(provider string, c *idClaims) bool {
	if !c.EmailVerified || c.Email == "" || c.PrivateRelay || strings.HasSuffix(c.Email, "@privaterelay.appleid.com") {
		return false
	}
	if provider != "GOOGLE" {
		return provider == "APPLE"
	}
	// Google may have verified an external address long ago. Google-controlled
	// addresses are the only ones that establish current ownership for linking.
	_, domain, ok := strings.Cut(c.Email, "@")
	return ok && (domain == "gmail.com" || (c.HostedDomain != "" && strings.EqualFold(domain, c.HostedDomain)))
}

func (o *staffOAuth) resolve(ctx context.Context, provider string, c *idClaims, digest, nonce string) (*Identity, bool, error) {
	if !time.Now().Before(c.Expires) {
		return nil, false, ErrInvalidCredentials
	}
	s := o.service
	var identity *Identity
	var totp string
	err := o.transaction(ctx, func(tx *sql.Tx) error {
		if provider == "APPLE" {
			//#nosec G202 -- only dialect placeholders are interpolated.
			result, err := tx.ExecContext(ctx, "DELETE FROM auth_staff_oauth_tickets WHERE scope = "+s.ph(1)+
				" AND kind = 'apple-nonce' AND digest = "+s.ph(2)+" AND expires > "+s.ph(3),
				o.config.Scope, staffOAuthDigest(nonce), time.Now().Unix())
			if err != nil {
				return err
			}
			if n, err := result.RowsAffected(); err != nil || n != 1 {
				return ErrInvalidCredentials
			}
		}
		if err := o.insertTicket(ctx, tx, provider, digest, c.Expires); err != nil {
			return err
		}
		var userID string
		//#nosec G202 -- only dialect placeholders are interpolated.
		err := tx.QueryRowContext(ctx, "SELECT user_id FROM auth_staff_oauth_links WHERE scope = "+s.ph(1)+
			" AND provider = "+s.ph(2)+" AND subject = "+s.ph(3), o.config.Scope, provider, c.Subject).Scan(&userID)
		first := errors.Is(err, sql.ErrNoRows)
		if first {
			if !staffOAuthCanLink(provider, c) {
				return ErrInvalidCredentials
			}
			//#nosec G202 -- only dialect placeholders are interpolated.
			err = tx.QueryRowContext(ctx, "SELECT MIN(id) FROM users WHERE lower(email) = "+s.ph(1)+" HAVING COUNT(*) = 1", c.Email).Scan(&userID)
		}
		if err != nil {
			return err
		}
		if found, err := s.txLockUser(ctx, tx, userID); err != nil || !found {
			return ErrInvalidCredentials
		}
		u, err := s.txUser(ctx, tx, userID)
		if err != nil || u == nil || (first && !strings.EqualFold(u.Email, c.Email)) {
			return ErrInvalidCredentials
		}
		if allowed, err := o.config.Allowed(ctx, tx, userID); err != nil || !allowed {
			return ErrInvalidCredentials
		}
		var version int64
		var disabled bool
		//#nosec G202 -- only dialect placeholders are interpolated.
		err = tx.QueryRowContext(ctx, "SELECT epoch, disabled FROM auth_session_epochs WHERE user_id = "+s.ph(1), userID).Scan(&version, &disabled)
		if disabled || (err != nil && !errors.Is(err, sql.ErrNoRows)) {
			return ErrInvalidCredentials
		}
		//#nosec G202 -- only dialect placeholders are interpolated.
		err = tx.QueryRowContext(ctx, "SELECT enabled FROM auth_totp WHERE subject = "+s.ph(1), userID).Scan(&totp)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return ErrInvalidCredentials
		}
		if first {
			//#nosec G202 -- only dialect placeholders are interpolated.
			if _, err := tx.ExecContext(ctx, "INSERT INTO auth_staff_oauth_links (scope, provider, subject, user_id) VALUES ("+
				s.ph(1)+","+s.ph(2)+","+s.ph(3)+","+s.ph(4)+")", o.config.Scope, provider, c.Subject, userID); err != nil {
				return err
			}
		}
		identity = u.identity("api")
		identity.sessionVersion = &version
		return nil
	})
	return identity, totp == "true", err
}

func (o *staffOAuth) transaction(ctx context.Context, apply func(*sql.Tx) error) error {
	db, err := o.service.k.SQL(ctx)
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := apply(tx); err != nil {
		return err
	}
	return tx.Commit()
}
