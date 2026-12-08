package auth

import (
	"context"
	"database/sql"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
)

func (s *Service) ensureSessionEpochSchema(ctx context.Context) error {
	db, err := s.k.SQL(ctx)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS auth_session_epochs (
		user_id text PRIMARY KEY,
		epoch bigint NOT NULL DEFAULT 0,
        disabled boolean NOT NULL DEFAULT false
	)`)
	return err
}

func (s *Service) sessionEpoch(ctx context.Context, userID string) (int64, error) {
	db, err := s.k.SQL(ctx)
	if err != nil {
		return 0, err
	}
	var epoch int64
	var disabled bool
	//#nosec G202 -- only the dialect placeholder is interpolated.
	err = db.QueryRowContext(ctx, "SELECT epoch, disabled FROM auth_session_epochs WHERE user_id = "+s.ph(1), userID).Scan(&epoch, &disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err == nil && disabled {
		return 0, ErrInvalidCredentials
	}
	return epoch, err
}

// BumpSessionEpoch invalidates a user's existing sessions. Pass the same
// transaction as the account change so disabling a user and revoking their
// sessions commit together.
func (s *Service) BumpSessionEpoch(ctx context.Context, tx *sql.Tx, userID string) error {
	//#nosec G202 -- only the dialect placeholder is interpolated.
	_, err := tx.ExecContext(ctx, "INSERT INTO auth_session_epochs (user_id, epoch) VALUES ("+s.ph(1)+", 1) "+
		"ON CONFLICT (user_id) DO UPDATE SET epoch = auth_session_epochs.epoch + 1", userID)
	return err
}

// SetSessionDisabled changes whether an account may hold an authenticated
// session and invalidates earlier sessions on either state transition.
func (s *Service) SetSessionDisabled(ctx context.Context, tx *sql.Tx, userID string, disabled bool) error {
	epoch := int64(0)
	if disabled {
		epoch = 1
	}
	//#nosec G202 -- only dialect placeholders are interpolated.
	_, err := tx.ExecContext(ctx, "INSERT INTO auth_session_epochs (user_id, epoch, disabled) VALUES ("+s.ph(1)+", "+s.ph(2)+", "+s.ph(3)+") "+
		"ON CONFLICT (user_id) DO UPDATE SET epoch = auth_session_epochs.epoch + 1, disabled = excluded.disabled "+
		"WHERE auth_session_epochs.disabled <> excluded.disabled", userID, epoch, disabled)
	return err
}

func (s *Service) adminSignOutEverywhere(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := chi.URLParam(r, "id")
	err := s.adminTx(ctx, func(tx *sql.Tx) error {
		found, err := s.txLockUser(ctx, tx, id)
		if err != nil {
			return err
		}
		if !found {
			return &httpError{status: http.StatusNotFound, msg: "user not found"}
		}
		target, err := s.txUser(ctx, tx, id)
		if err != nil {
			return err
		}
		if target == nil {
			return &httpError{status: http.StatusNotFound, msg: "user not found"}
		}
		if err := s.adminTargetErr(r, target); err != nil {
			return err
		}
		return s.BumpSessionEpoch(ctx, tx, id)
	})
	if err != nil {
		s.failAdmin(w, "sign out everywhere", err)
		return
	}
	s.fire(ctx, EventLogoutEverywhere, map[string]string{"user_id": id, "actor_id": actorOf(r)})
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

func (s *Service) changePassword(ctx context.Context, userID, oldHash, newHash string) error {
	db, err := s.k.SQL(ctx)
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	//#nosec G202 -- only dialect placeholders are interpolated.
	res, err := tx.ExecContext(ctx, "UPDATE users SET password_hash = "+s.ph(1)+" WHERE id = "+s.ph(2)+" AND password_hash = "+s.ph(3), newHash, userID, oldHash)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrInvalidCredentials
	}
	if err := s.BumpSessionEpoch(ctx, tx, userID); err != nil {
		return err
	}
	return tx.Commit()
}
