package testdb

import (
	"context"
	"strings"
	"testing"
)

func TestValidateDatabaseName(t *testing.T) {
	for _, test := range []struct {
		name    string
		wantErr bool
	}{
		{name: "zel_test"},
		{name: "ci_database_test"},
		{name: "zel_dev", wantErr: true},
		{name: "postgres", wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := validateDatabaseName(test.name)
			if (err != nil) != test.wantErr {
				t.Fatalf("validateDatabaseName(%q) error = %v, wantErr %t", test.name, err, test.wantErr)
			}
		})
	}
}

func TestNewPoolRefusesDevelopmentDatabaseBeforeConnecting(t *testing.T) {
	_, err := NewPool(t, context.Background(), "postgres://user:password@127.0.0.1:1/zel_dev?sslmode=disable", "safety")
	if err == nil || !strings.Contains(err.Error(), "must end in _test") {
		t.Fatalf("NewPool error = %v, want refusal before connecting to a non-test database", err)
	}
}
