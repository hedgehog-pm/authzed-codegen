package spicedb

import (
	"context"
	"fmt"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
	"github.com/hedgehog-pm/authzed-codegen/pkg/authz"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func (e *Engine) CheckBulkPermissions(ctx context.Context, checks []authz.PermissionCheck) ([]authz.CheckResult, error) {
	if len(checks) == 0 {
		return []authz.CheckResult{}, nil
	}
	items := make([]*v1.CheckBulkPermissionsRequestItem, len(checks))
	for i, check := range checks {
		caveats, err := serializeCaveatMap(check.CaveatContext)
		if err != nil {
			return nil, fmt.Errorf("check %d: %w", i, err)
		}
		items[i] = &v1.CheckBulkPermissionsRequestItem{
			Resource:   objectReference(check.Resource),
			Permission: string(check.Permission),
			Subject: &v1.SubjectReference{
				Object:           objectReference(check.Subject),
				OptionalRelation: check.SubRelation,
			},
			Context: caveats,
		}
	}
	response, err := e.client.CheckBulkPermissions(ctx, &v1.CheckBulkPermissionsRequest{
		Consistency: e.consistency(ctx),
		Items:       items,
	})
	if err != nil {
		return nil, err
	}
	pairs := response.GetPairs()
	if len(pairs) != len(items) {
		return nil, fmt.Errorf("expected %d permission results, got %d", len(items), len(pairs))
	}
	results := make([]authz.CheckResult, len(pairs))
	for i, pair := range pairs {
		if !proto.Equal(pair.GetRequest(), items[i]) {
			return nil, fmt.Errorf("unexpected permission check at index %d", i)
		}
		if problem := pair.GetError(); problem != nil {
			results[i].Err = status.ErrorProto(problem)
			continue
		}
		item := pair.GetItem()
		switch item.GetPermissionship() {
		case v1.CheckPermissionResponse_PERMISSIONSHIP_HAS_PERMISSION:
			results[i].Allowed = true
		case v1.CheckPermissionResponse_PERMISSIONSHIP_NO_PERMISSION:
			continue
		case v1.CheckPermissionResponse_PERMISSIONSHIP_CONDITIONAL_PERMISSION:
			results[i].Err = &authz.ConditionalPermissionError{MissingKeys: item.GetPartialCaveatInfo().GetMissingRequiredContext()}
		default:
			return nil, fmt.Errorf("invalid permission result at index %d", i)
		}
	}
	return results, nil
}

func objectReference(resource authz.Resource) *v1.ObjectReference {
	return &v1.ObjectReference{ObjectType: string(resource.Type), ObjectId: string(resource.ID)}
}
