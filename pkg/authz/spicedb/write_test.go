package spicedb_test

import (
	"testing"

	"github.com/hedgehog-pm/authzed-codegen/example/authzed/bookingsvc"
	"github.com/hedgehog-pm/authzed-codegen/pkg/authz"
	"github.com/stretchr/testify/require"
)

func TestWriteRelationSet(t *testing.T) {
	ctx := t.Context()
	employee := bookingsvc.Employee("test-set")
	user := bookingsvc.User("test-user")
	access := authz.NewRelationSet(map[string]func(bookingsvc.Employee) authz.Relationship{
		"view": bookingsvc.Employee.Viewer,
	})
	require.Error(t, authz.Write(ctx, employee.Account(user).Touch(), access.Replace(employee, []string{"bad"})))
	accounts, err := employee.ReadAccountUserRelations(ctx)
	require.NoError(t, err)
	require.Empty(t, accounts)
	for range 2 {
		require.NoError(t, authz.Write(ctx, employee.Account(user).Touch(), access.Replace(employee, []string{"view", "view"})))
	}
	_, ok, err := employee.ReadViewerUserWildcard(ctx)
	require.NoError(t, err)
	require.True(t, ok)
	require.NoError(t, authz.Write(ctx, access.Replace(employee, nil)))
	_, ok, err = employee.ReadViewerUserWildcard(ctx)
	require.NoError(t, err)
	require.False(t, ok)
	accounts, err = employee.ReadAccountUserRelations(ctx)
	require.NoError(t, err)
	require.Len(t, accounts, 1)
}
