package store

import (
	"context"
	"errors"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
)

func TestProxyAccessAuditFailureRollsBack(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	mock.ExpectBegin()
	mock.ExpectExec("SELECT pg_advisory_xact_lock").WithArgs("target").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery("SELECT operator_paused").WithArgs("target").
		WillReturnRows(sqlmock.NewRows([]string{"operator_paused", "quota_exhausted_pause", "proxy_access_state"}).AddRow(false, false, "active"))
	mock.ExpectExec("INSERT INTO account_quota_states").WithArgs("target", true, "paused").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery("INSERT INTO audit_logs").WillReturnError(errors.New("audit unavailable"))
	mock.ExpectRollback()

	err = (&postgresStore{db: db}).SetOperatorProxyPause(context.Background(), "target", true, &AuditLog{
		Action: "admin.user.proxy.pause", ActorUUID: "actor",
		Details: map[string]any{"target_uuid": "target", "reason": "test"},
	})
	if err == nil {
		t.Fatal("expected audit write failure")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
