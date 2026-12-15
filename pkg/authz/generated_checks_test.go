package authz_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/hedgehog-pm/authzed-codegen/example/authzed/extsvc"
	"github.com/hedgehog-pm/authzed-codegen/example/authzed/menusvc"
	"github.com/hedgehog-pm/authzed-codegen/pkg/authz"
)

type checkEngine struct {
	authz.Engine
	check func(context.Context, authz.Resource, authz.Permission, authz.Type, []authz.ID) error
}

func (e checkEngine) CheckPermission(ctx context.Context, resource authz.Resource, permission authz.Permission, subject authz.Type, ids []authz.ID) error {
	return e.check(ctx, resource, permission, subject, ids)
}

func TestContextualGeneratedChecks(t *testing.T) {
	previous := authz.DefaultEngine
	t.Cleanup(func() { authz.SetDefaultEngine(previous) })

	order := menusvc.Order("order")
	tests := []struct {
		name    string
		subject authz.SubjectProvider
		typ     authz.Type
	}{
		{name: "user", subject: menusvc.User("actor"), typ: menusvc.TypeUser},
		{name: "customer", subject: menusvc.Customer("actor"), typ: menusvc.TypeCustomer},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := authz.WithSubject(context.Background(), tt.subject)
			calls := 0
			authz.SetDefaultEngine(checkEngine{check: func(ctx context.Context, resource authz.Resource, permission authz.Permission, subject authz.Type, ids []authz.ID) error {
				calls++
				require.Equal(t, authz.Resource{Type: menusvc.TypeOrder, ID: "order"}, resource)
				require.Equal(t, authz.Permission(menusvc.OrderWrite), permission)
				require.Equal(t, tt.typ, subject)
				require.Equal(t, []authz.ID{"actor"}, ids)
				require.Equal(t, authz.ConsistencyFullyConsistent, authz.GetConsistency(ctx))
				return nil
			}})

			require.NoError(t, order.RequireWrite(ctx))
			ok, err := order.CanWrite(ctx)
			require.NoError(t, err)
			require.True(t, ok)
			require.Equal(t, 2, calls)
		})
	}

	authz.SetDefaultEngine(checkEngine{check: func(context.Context, authz.Resource, authz.Permission, authz.Type, []authz.ID) error {
		t.Fatal("unsupported or missing subject reached the engine")
		return nil
	}})
	ctx := authz.WithSubject(context.Background(), extsvc.User("actor"))
	require.ErrorIs(t, order.RequireWrite(ctx), authz.ErrDenied)
	ok, err := order.CanWrite(ctx)
	require.NoError(t, err)
	require.False(t, ok)
	require.ErrorIs(t, order.RequireWrite(context.Background()), authz.ErrNoSubject)
}
