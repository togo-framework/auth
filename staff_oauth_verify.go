package auth

// The provider/JWKS verification follows Dubistay website customer auth (71cd597).

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Verification of the ID token a Google or Apple SDK hands to the page or the app. Nothing here talks to an account: it answers one question, "is this token a
// fresh, correctly signed token from that provider, for one of OUR client IDs, and who is it about". Account rules live in staff_oauth.go.
//
// What is checked, in this order, and every failure is the same errIDToken (the caller never tells the reason to the client):
//   - three base64url parts, the header names an algorithm in the provider's allowed list (RS256, ES256: never "none", never HS*) and a kid;
//   - the signature, with the key of that kid from the provider's JWKS (fetched over https only, never through a redirect, cached, size-capped);
//   - iss is exactly one of the provider's issuers; aud (a string or a list) contains one of OUR configured client IDs; sub is present;
//   - exp is in the future and iat is not in the future, with up to two minutes of future clock skew for iat;
//   - nonce, when the server issued one: the token's nonce claim equals it, or equals its SHA-256 hex (native Apple sign-in hashes the nonce it hands to Apple);
//   - email and email_verified are read (Google: bool, Apple: bool or "true"/"false") and is_private_email for Apple's relay addresses.
// No provider token is stored or logged, and no network call is made when the token is malformed.

var errIDToken = errors.New("oauth: id token refused")

const (
	jwksMaxBody  = 128 << 10
	jwksMinTTL   = 5 * time.Minute
	jwksMaxTTL   = 24 * time.Hour
	jwksDefTTL   = time.Hour
	jwksRefetch  = time.Minute // an unknown kid refetches the set at most this often
	tokenSkew    = 2 * time.Minute
	idTokenMax   = 4096
	idTokenParts = 3
)

// idClaims is what the caller may use from a verified token.
type idClaims struct {
	Subject       string
	Email         string // lower-case, "" when the token has none
	EmailVerified bool
	PrivateRelay  bool // Apple "hide my e-mail"
	HostedDomain  string
	Expires       time.Time
}

// oauthProvider is one identity provider: where its keys are, who signs, which algorithms, and which audiences are ours.
type oauthProvider struct {
	Name         string // GOOGLE | APPLE
	Issuers      []string
	JWKSURL      string
	Algs         []string
	Audiences    func() []string
	presentation func(audience, presenter string) bool

	// HTTP is the client for the JWKS fetch. Production: a client with a timeout that refuses every redirect. Tests: the httptest TLS server's client.
	HTTP *http.Client
	now  func() time.Time

	mu       sync.Mutex
	keys     map[string]any // kid -> *rsa.PublicKey | *ecdsa.PublicKey
	fetched  time.Time
	expires  time.Time
	lastMiss time.Time
}

func newHTTPNoRedirect() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		// a JWKS answer is never a redirect: following one would let a hijacked name send the fetch somewhere else
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func googleProvider(audiences func() []string) *oauthProvider {
	return &oauthProvider{
		Name:      "GOOGLE",
		Issuers:   []string{"https://accounts.google.com", "accounts.google.com"},
		JWKSURL:   "https://www.googleapis.com/oauth2/v3/certs",
		Algs:      []string{"RS256"},
		Audiences: audiences,
		HTTP:      newHTTPNoRedirect(),
		now:       time.Now,
	}
}

func appleProvider(audiences func() []string) *oauthProvider {
	return &oauthProvider{
		Name:      "APPLE",
		Issuers:   []string{"https://appleid.apple.com"},
		JWKSURL:   "https://appleid.apple.com/auth/keys",
		Algs:      []string{"RS256", "ES256"},
		Audiences: audiences,
		HTTP:      newHTTPNoRedirect(),
		now:       time.Now,
	}
}

// Configured says whether this provider has at least one client ID, i.e. whether the button and the endpoint are on.
func (p *oauthProvider) Configured() bool { return len(p.Audiences()) > 0 }

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

type rawClaims struct {
	Iss           string          `json:"iss"`
	Aud           json.RawMessage `json:"aud"`
	Azp           string          `json:"azp"`
	Sub           string          `json:"sub"`
	Exp           json.Number     `json:"exp"`
	Iat           json.Number     `json:"iat"`
	Nonce         string          `json:"nonce"`
	Email         string          `json:"email"`
	EmailVerified json.RawMessage `json:"email_verified"`
	PrivateEmail  json.RawMessage `json:"is_private_email"`
	HostedDomain  string          `json:"hd"`
}

// Verify checks token and returns its claims. nonce is the value the client says it put in the sign-in request ("" = none was sent).
func (p *oauthProvider) Verify(ctx context.Context, token, nonce string) (*idClaims, error) {
	if len(token) == 0 || len(token) > idTokenMax {
		return nil, errIDToken
	}
	parts := strings.Split(token, ".")
	if len(parts) != idTokenParts {
		return nil, errIDToken
	}
	hb, err1 := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	cb, err2 := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, errIDToken
	}
	var h jwtHeader
	if json.Unmarshal(hb, &h) != nil || h.Kid == "" || !oaContains(p.Algs, h.Alg) {
		return nil, errIDToken
	}
	var c rawClaims
	dec := json.NewDecoder(strings.NewReader(string(cb)))
	dec.UseNumber()
	if dec.Decode(&c) != nil {
		return nil, errIDToken
	}
	// cheap claim checks before any network: a token for somebody else's client never costs us a fetch
	aud := singleAudience(c.Aud)
	if !oaContains(p.Issuers, c.Iss) || c.Sub == "" || len(c.Sub) > 255 || !oaContains(p.Audiences(), aud) ||
		(p.presentation != nil && !p.presentation(aud, c.Azp)) {
		return nil, errIDToken
	}
	now := p.now()
	exp, iat := unixOf(c.Exp), unixOf(c.Iat)
	if exp.IsZero() || !now.Before(exp) || iat.IsZero() || iat.After(now.Add(tokenSkew)) || now.Sub(iat) > 10*time.Minute {
		return nil, errIDToken
	}
	key, err := p.key(ctx, h.Kid)
	if err != nil {
		return nil, errIDToken
	}
	if !verifySignature(h.Alg, key, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, errIDToken
	}
	if nonce != "" {
		sum := sha256.Sum256([]byte(nonce))
		hashed := hex.EncodeToString(sum[:])
		if c.Nonce == "" || (subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(nonce)) != 1 && subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(hashed)) != 1) {
			return nil, errIDToken
		}
	}
	return &idClaims{
		Subject: c.Sub, Email: strings.ToLower(strings.TrimSpace(c.Email)), EmailVerified: truthy(c.EmailVerified), PrivateRelay: truthy(c.PrivateEmail),
		HostedDomain: c.HostedDomain, Expires: exp,
	}, nil
}

func oaContains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func singleAudience(raw json.RawMessage) string {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil && len(many) == 1 {
		return many[0]
	}
	return ""
}

func unixOf(n json.Number) time.Time {
	if n == "" {
		return time.Time{}
	}
	f, err := n.Float64()
	if err != nil || f <= 0 || f > 4e10 {
		return time.Time{}
	}
	return time.Unix(int64(f), 0)
}

// truthy reads a claim that is a bool for Google and a bool or the string "true" for Apple.
func truthy(raw json.RawMessage) bool {
	var b bool
	if json.Unmarshal(raw, &b) == nil {
		return b
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s == "true"
	}
	return false
}

func verifySignature(alg string, key any, signed, sig []byte) bool {
	sum := sha256.Sum256(signed)
	switch alg {
	case "RS256":
		pk, ok := key.(*rsa.PublicKey)
		return ok && rsa.VerifyPKCS1v15(pk, crypto.SHA256, sum[:], sig) == nil
	case "ES256":
		pk, ok := key.(*ecdsa.PublicKey)
		if !ok || len(sig) != 64 || pk.Curve != elliptic.P256() {
			return false
		}
		r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		return ecdsa.Verify(pk, sum[:], r, s)
	}
	return false
}

// key returns the public key of kid, fetching the provider's set when it is not cached, expired, or the kid is unknown (at most once a minute for an unknown kid).
func (p *oauthProvider) key(ctx context.Context, kid string) (any, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if k, ok := p.keys[kid]; ok && now.Before(p.expires) {
		return k, nil
	}
	if p.keys != nil && now.Before(p.expires) && now.Sub(p.lastMiss) < jwksRefetch {
		return nil, errIDToken // the set is fresh and this kid is not in it, and we looked a moment ago
	}
	if err := p.fetch(ctx, now); err != nil {
		// the provider is unreachable: keys we already hold stay good until jwksMaxTTL after they were fetched
		if k, ok := p.keys[kid]; ok && now.Sub(p.fetched) < jwksMaxTTL {
			return k, nil
		}
		return nil, err
	}
	if k, ok := p.keys[kid]; ok {
		return k, nil
	}
	p.lastMiss = now
	return nil, errIDToken
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (p *oauthProvider) fetch(ctx context.Context, now time.Time) error {
	u, err := url.Parse(p.JWKSURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("oauth: JWKS URL for %s must be https", p.Name)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.JWKSURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := p.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK { // a redirect (3xx) lands here too: refused, not followed
		return fmt.Errorf("oauth: JWKS answered %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, jwksMaxBody+1))
	if err != nil || len(body) > jwksMaxBody {
		return errors.New("oauth: JWKS answer unreadable or too large")
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if json.Unmarshal(body, &set) != nil || len(set.Keys) == 0 || len(set.Keys) > 50 {
		return errors.New("oauth: JWKS answer is not a key set")
	}
	keys := map[string]any{}
	for _, k := range set.Keys {
		if k.Kid == "" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		if pub := k.public(); pub != nil {
			keys[k.Kid] = pub
		}
	}
	if len(keys) == 0 {
		return errors.New("oauth: JWKS has no usable key")
	}
	ttl := jwksDefTTL
	if cc := resp.Header.Get("Cache-Control"); cc != "" {
		for _, d := range strings.Split(cc, ",") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(d), "max-age="); ok {
				if n, err := strconv.Atoi(v); err == nil {
					ttl = time.Duration(n) * time.Second
				}
			}
		}
	}
	ttl = min(max(ttl, jwksMinTTL), jwksMaxTTL)
	p.keys, p.fetched, p.expires, p.lastMiss = keys, now, now.Add(ttl), time.Time{}
	return nil
}

func (k jwk) public() any {
	switch k.Kty {
	case "RSA":
		nb, e1 := base64.RawURLEncoding.DecodeString(k.N)
		eb, e2 := base64.RawURLEncoding.DecodeString(k.E)
		if e1 != nil || e2 != nil || len(nb) < 256 || len(eb) == 0 || len(eb) > 4 { // 2048 bits at least
			return nil
		}
		e := 0
		for _, b := range eb {
			e = e<<8 | int(b)
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}
	case "EC":
		if k.Crv != "P-256" {
			return nil
		}
		xb, e1 := base64.RawURLEncoding.DecodeString(k.X)
		yb, e2 := base64.RawURLEncoding.DecodeString(k.Y)
		if e1 != nil || e2 != nil || len(xb) != 32 || len(yb) != 32 {
			return nil
		}
		pk := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}
		if !pk.Curve.IsOnCurve(pk.X, pk.Y) {
			return nil
		}
		return pk
	}
	return nil
}
