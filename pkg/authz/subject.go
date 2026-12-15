package authz

import (
	"context"
	"errors"
)

var ErrDenied = ErrPermissionDenied
var ErrNoSubject = errors.New("no subject in context")

// SubjectProvider is implemented by generated resource types.
type SubjectProvider interface {
	ToSubject() Subject
}

func (s Subject) ToSubject() Subject {
	return s
}

type subjectKey struct{}

type contextSubject struct {
	typ Type
	id  ID
}

// WithSubject carries one authenticated, concrete subject through the request.
// An invalid subject shadows any previously set subject and cannot grant access.
func WithSubject(ctx context.Context, provider SubjectProvider) context.Context {
	var value contextSubject
	if provider != nil {
		subject := provider.ToSubject()
		if subject.Type != "" && len(subject.IDs) == 1 && subject.IDs[0] != "" && subject.IDs[0] != WildcardID {
			value = contextSubject{typ: subject.Type, id: subject.IDs[0]}
		}
	}
	return context.WithValue(ctx, subjectKey{}, value)
}

// Require checks the context subject at full consistency. The callback
// adapts the subject to the existing generated Check method.
func Require(ctx context.Context, check func(context.Context, Subject) (bool, error)) error {
	value, ok := ctx.Value(subjectKey{}).(contextSubject)
	if !ok || value.typ == "" || value.id == "" {
		return ErrNoSubject
	}

	allowed, err := check(WithConsistency(ctx, ConsistencyFullyConsistent), Subject{
		Type: value.typ,
		IDs:  []ID{value.id},
	})
	if err != nil {
		return err
	}
	if !allowed {
		return ErrDenied
	}
	return nil
}

// Can converts a hard denial to false without discarding conditional
// permission errors or failures of the check itself.
func Can(err error) (bool, error) {
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, ErrConditionalPermission) && errors.Is(err, ErrDenied) {
		return false, nil
	}
	return false, err
}
