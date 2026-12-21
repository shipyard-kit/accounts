package store

import (
	"context"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
)

func TestAppleLockContention(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := &postgresStore{db: db}
	for _, acquired := range []bool{false, true} {
		mock.ExpectBegin()
		mock.ExpectQuery("SELECT pg_try_advisory_xact_lock").WithArgs("apple:user").WillReturnRows(sqlmock.NewRows([]string{"locked"}).AddRow(acquired))
		mock.ExpectRollback()
		called := false
		err = s.WithAppleLock(context.Background(), "user", func() error { called = true; return nil })
		if called != acquired || (err == nil) != acquired {
			t.Fatalf("lock=%v called=%v error=%v", acquired, called, err)
		}
	}
	if err = mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
