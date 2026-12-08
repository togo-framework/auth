package auth

import (
	"context"
	"database/sql"
	"errors"

	"golang.org/x/crypto/bcrypt"
)

// ErrInvalidCredentials is returned when email/password don't match.
var ErrInvalidCredentials = errors.New("invalid credentials")

// dummyHash equalizes login timing when an email doesn't exist, preventing user
// enumeration via response-time differences.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("timing-equalizer"), bcrypt.DefaultCost)

func (s *Service) sqlDB() *sql.DB {
	db, _ := s.k.SQL(context.Background())
	return db
}

func (u User) identity(guard string) *Identity {
	return &Identity{
		ID:          u.ID,
		Email:       u.Email,
		Roles:       splitCSV(u.Roles),
		Permissions: splitCSV(u.Permissions),
		Guard:       guard,
	}
}

// dbAuthenticator is the default guard: users table + bcrypt.
type dbAuthenticator struct{ s *Service }

func (d *dbAuthenticator) Attempt(ctx context.Context, email, password string) (*Identity, error) {
	u, err := d.s.userByEmail(ctx, email)
	if err != nil {
		return nil, err
	}
	if u == nil {
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(password)) // constant-time
		return nil, ErrInvalidCredentials
	}
	version, err := d.s.sessionEpoch(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	// The password snapshot must still be current after reading the epoch.
	// An update after this check bumps the epoch and invalidates the token.
	current, err := d.s.userByID(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	if current == nil || current.PasswordHash != u.PasswordHash || !checkPassword(u.PasswordHash, password) {
		return nil, ErrInvalidCredentials
	}
	id := current.identity("api")
	id.sessionVersion = &version
	return id, nil
}

func (d *dbAuthenticator) ByID(ctx context.Context, id string) (*Identity, error) {
	u, err := d.s.users().Find(ctx, id)
	if err != nil || u == nil {
		return nil, err
	}
	return u.identity("api"), nil
}
