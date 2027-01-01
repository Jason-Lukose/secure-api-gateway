package store

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestStore_WaitsForPostgresAtStart(t *testing.T) {
	refused := errors.New("connection refused")
	for name, tc := range map[string]struct {
		answers []error // the last one repeats
		want    error
		calls   int
	}{
		"comes up":       {[]error{refused, &pgconn.PgError{Code: startingUp}, nil}, nil, 3},
		"wrong password": {[]error{&pgconn.PgError{Code: "28P01"}}, &pgconn.PgError{Code: "28P01"}, 1},
		"never":          {[]error{refused}, refused, 11},
	} {
		synctest.Test(t, func(t *testing.T) {
			calls := 0
			err := untilReachable(t.Context(), 10*time.Second-time.Millisecond, func(context.Context) error {
				calls++
				return tc.answers[min(calls, len(tc.answers))-1]
			})
			if calls != tc.calls || (err == nil) != (tc.want == nil) || err != nil && err.Error() != tc.want.Error() {
				t.Errorf("%s: %v after %d calls, want %v after %d", name, err, calls, tc.want, tc.calls)
			}
		})
	}
}
