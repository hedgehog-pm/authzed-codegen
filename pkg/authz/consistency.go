package authz

import (
	"context"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
)

// Revision is an opaque SpiceDB write token.
type Revision string

func FullyConsistent() *v1.Consistency {
	return &v1.Consistency{Requirement: &v1.Consistency_FullyConsistent{FullyConsistent: true}}
}

// MinimizeLatency allows stale reads.
func MinimizeLatency() *v1.Consistency {
	return &v1.Consistency{Requirement: &v1.Consistency_MinimizeLatency{MinimizeLatency: true}}
}

func AtLeastAsFresh(token Revision) *v1.Consistency {
	return &v1.Consistency{Requirement: &v1.Consistency_AtLeastAsFresh{
		AtLeastAsFresh: &v1.ZedToken{Token: string(token)},
	}}
}

func AtExactSnapshot(token Revision) *v1.Consistency {
	return &v1.Consistency{Requirement: &v1.Consistency_AtExactSnapshot{
		AtExactSnapshot: &v1.ZedToken{Token: string(token)},
	}}
}

type consistencyKey struct{}

// WithConsistency overrides the engine policy for reads using this context.
func WithConsistency(ctx context.Context, policy *v1.Consistency) context.Context {
	return context.WithValue(ctx, consistencyKey{}, policy)
}

func GetConsistency(ctx context.Context) *v1.Consistency {
	policy, _ := ctx.Value(consistencyKey{}).(*v1.Consistency)
	return policy
}
