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
	if provider == nil {
		return context.WithValue(ctx, subjectKey{}, contextSubject{})
	}

	subject := provider.ToSubject()
	if subject.Type == "" || len(subject.IDs) != 1 {
		return context.WithValue(ctx, subjectKey{}, contextSubject{})
	}

	id := subject.IDs[0]
	if id == "" || id == WildcardID {
		return context.WithValue(ctx, subjectKey{}, contextSubject{})
	}

	return context.WithValue(ctx, subjectKey{}, contextSubject{typ: subject.Type, id: id})
}

// IsSubject сравнивает тип и ID с субъектом, установленным через WithSubject.
func IsSubject(ctx context.Context, provider SubjectProvider) bool {
	current, ok := ctx.Value(subjectKey{}).(contextSubject)
	if !ok || current.id == "" || provider == nil {
		return false
	}
	subject := provider.ToSubject()
	return current.typ == subject.Type && len(subject.IDs) == 1 && current.id == subject.IDs[0]
}

// Require checks the context subject using the request consistency policy. The callback
// adapts the subject to the existing generated Check method.
func Require(ctx context.Context, check func(context.Context, Subject) (bool, error)) error {
	subject, _ := ctx.Value(subjectKey{}).(contextSubject)
	if subject.id == "" {
		return ErrNoSubject
	}

	allowed, err := check(ctx, Subject{
		Type: subject.typ,
		IDs:  []ID{subject.id},
	})
	if err != nil {
		return err
	}
	if !allowed {
		return ErrDenied
	}
	return nil
}

// CheckResultFromError converts a hard denial to false without discarding conditional
// permission errors or failures of the check itself.
func CheckResultFromError(err error) (bool, error) {
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, ErrConditionalPermission) && errors.Is(err, ErrDenied) {
		return false, nil
	}
	return false, err
}
