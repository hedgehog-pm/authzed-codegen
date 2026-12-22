package authz

import (
	"context"
	"fmt"
)

type PermissionCheck struct {
	Resource      Resource
	Permission    Permission
	Subject       Resource
	SubRelation   string
	CaveatContext map[string]any
}

// Результаты идут в порядке запроса. Для условного доступа Err содержит ConditionalPermissionError.
type CheckResult struct {
	Allowed bool
	Err     error
}

func AllowedPermissions[P ~string](ctx context.Context, resource, subject Resource, permissions []P) ([]P, error) {
	if subject.ID == "" || subject.ID == WildcardID || resource.ID == "" {
		return nil, ErrNoInput
	}
	if len(permissions) == 0 {
		return []P{}, nil
	}
	checks := make([]PermissionCheck, len(permissions))
	for i, p := range permissions {
		checks[i] = PermissionCheck{Resource: resource, Subject: subject, Permission: Permission(p)}
	}
	results, err := GetEngine(ctx).CheckBulkPermissions(ctx, checks)
	if err != nil {
		return nil, err
	}
	if len(results) != len(checks) {
		return nil, fmt.Errorf("expected %d permission results, got %d", len(checks), len(results))
	}
	allowed := make([]P, 0, len(results))
	for i, result := range results {
		if result.Err != nil {
			return nil, fmt.Errorf("check %s: %w", permissions[i], result.Err)
		}
		if result.Allowed {
			allowed = append(allowed, permissions[i])
		}
	}
	return allowed, nil
}
