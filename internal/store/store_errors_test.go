package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"qits.wohlben.eu/qits-idp-goservice/internal/store"
)

var errFake = errors.New("fake failure")

// fakeRows yields one row whose Scan fails (scanFails) or no rows and a failing Err.
type fakeRows struct {
	pgx.Rows
	scanFails bool
	next      bool
}

func (r *fakeRows) Next() bool {
	if r.scanFails && !r.next {
		r.next = true
		return true
	}
	return false
}
func (r *fakeRows) Scan(...any) error { return errFake }
func (r *fakeRows) Err() error {
	if r.scanFails {
		return nil
	}
	return errFake
}
func (r *fakeRows) Close()                                       {}
func (r *fakeRows) CommandTag() pgconn.CommandTag                { return pgconn.CommandTag{} }
func (r *fakeRows) FieldDescriptions() []pgconn.FieldDescription { return nil }

// fakeDB fails Exec and drives Query through the scan / rows.Err error branches.
type fakeDB struct{ scanFails bool }

func (f fakeDB) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, errFake
}
func (f fakeDB) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return &fakeRows{scanFails: f.scanFails}, nil
}
func (f fakeDB) QueryRow(context.Context, string, ...any) pgx.Row { return nil }

func TestExecAndRowsErrorsPropagate(t *testing.T) {
	ctx := context.Background()
	u := pgtype.UUID{Valid: true}
	for _, scanFails := range []bool{true, false} {
		q := store.New(fakeDB{scanFails: scanFails})
		lists := map[string]func() error{
			"ListAllUserRoles":               func() error { _, err := q.ListAllUserRoles(ctx); return err },
			"ListCommissionedClientsByOwner": func() error { _, err := q.ListCommissionedClientsByOwner(ctx, "o"); return err },
			"ListCommissionedTokensByOwner":  func() error { _, err := q.ListCommissionedTokensByOwner(ctx, "o"); return err },
			"ListLiveDevicesByUser":          func() error { _, err := q.ListLiveDevicesByUser(ctx, store.ListLiveDevicesByUserParams{}); return err },
			"ListRefreshFamiliesByPeer":      func() error { _, err := q.ListRefreshFamiliesByPeer(ctx, u); return err },
			"ListRefreshTokensByFamilyAndUser": func() error {
				_, err := q.ListRefreshTokensByFamilyAndUser(ctx, store.ListRefreshTokensByFamilyAndUserParams{})
				return err
			},
			"ListRefreshTokensByUser":       func() error { _, err := q.ListRefreshTokensByUser(ctx, u); return err },
			"ListServiceClients":            func() error { _, err := q.ListServiceClients(ctx); return err },
			"ListSigningKeys":               func() error { _, err := q.ListSigningKeys(ctx); return err },
			"ListUserRoles":                 func() error { _, err := q.ListUserRoles(ctx, u); return err },
			"ListUsers":                     func() error { _, err := q.ListUsers(ctx); return err },
			"ListWebAuthnCredentialsByUser": func() error { _, err := q.ListWebAuthnCredentialsByUser(ctx, u); return err },
		}
		for name, fn := range lists {
			if err := fn(); !errors.Is(err, errFake) {
				t.Errorf("scanFails=%v %s: got %v", scanFails, name, err)
			}
		}
	}

	q := store.New(fakeDB{})
	execs := map[string]func() error{
		"DeleteCommissionedClient": func() error { _, err := q.DeleteCommissionedClient(ctx, "c"); return err },
		"DeleteCommissionedToken":  func() error { _, err := q.DeleteCommissionedToken(ctx, u); return err },
		"DeleteServiceClient":      func() error { _, err := q.DeleteServiceClient(ctx, "c"); return err },
		"DeleteUser":               func() error { _, err := q.DeleteUser(ctx, u); return err },
		"DeleteWebAuthnCredential": func() error {
			_, err := q.DeleteWebAuthnCredential(ctx, store.DeleteWebAuthnCredentialParams{})
			return err
		},
		"RevokeRefreshTokenFamily": func() error {
			_, err := q.RevokeRefreshTokenFamily(ctx, store.RevokeRefreshTokenFamilyParams{})
			return err
		},
		"UpdateUserPassword": func() error { _, err := q.UpdateUserPassword(ctx, store.UpdateUserPasswordParams{}); return err },
	}
	for name, fn := range execs {
		if err := fn(); !errors.Is(err, errFake) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}
