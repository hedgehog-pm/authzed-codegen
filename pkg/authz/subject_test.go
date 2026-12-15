package authz

import (
	"context"
	"errors"
	"testing"
)

func TestRequire(t *testing.T) {
	subject := Subject{Type: "test/account", IDs: []ID{"account"}}
	ctx := WithSubject(context.Background(), subject)
	technicalErr := errors.New("check failed")
	conditionalErr := &ConditionalPermissionError{MissingKeys: []string{"tenant"}}

	tests := []struct {
		name    string
		allowed bool
		err     error
		want    error
		canErr  error
	}{
		{name: "granted", allowed: true},
		{name: "negative result", want: ErrDenied},
		{name: "hard denial", err: ErrPermissionDenied, want: ErrDenied},
		{name: "conditional", err: conditionalErr, want: conditionalErr, canErr: conditionalErr},
		{name: "technical failure", err: technicalErr, want: technicalErr, canErr: technicalErr},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Require(ctx, func(ctx context.Context, got Subject) (bool, error) {
				if got.Type != subject.Type || len(got.IDs) != 1 || got.IDs[0] != subject.IDs[0] {
					t.Fatalf("unexpected subject: %+v", got)
				}
				if GetConsistency(ctx) != ConsistencyFullyConsistent {
					t.Fatal("expected fully consistent check")
				}
				return tt.allowed, tt.err
			})
			if !errors.Is(err, tt.want) {
				t.Fatalf("Require() = %v, want %v", err, tt.want)
			}
			ok, err := Can(err)
			if ok != tt.allowed || !errors.Is(err, tt.canErr) {
				t.Fatalf("Can() = %v, %v; want %v, %v", ok, err, tt.allowed, tt.canErr)
			}
		})
	}
}

func TestRequireInvalidSubject(t *testing.T) {
	ctx := WithSubject(context.Background(), Subject{Type: "test/account", IDs: []ID{"account"}})
	tests := []struct {
		name string
		ctx  context.Context
	}{
		{name: "missing", ctx: context.Background()},
		{name: "nil provider", ctx: WithSubject(ctx, nil)},
		{name: "empty type", ctx: WithSubject(ctx, Subject{IDs: []ID{"account"}})},
		{name: "empty IDs", ctx: WithSubject(ctx, Subject{Type: "test/account"})},
		{name: "empty ID", ctx: WithSubject(ctx, Subject{Type: "test/account", IDs: []ID{""}})},
		{name: "wildcard", ctx: WithSubject(ctx, Subject{Type: "test/account", IDs: []ID{WildcardID}})},
		{name: "multiple IDs", ctx: WithSubject(ctx, Subject{Type: "test/account", IDs: []ID{"first", "second"}})},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Require(tt.ctx, func(context.Context, Subject) (bool, error) {
				t.Fatal("invalid subject reached the permission check")
				return true, nil
			})
			if !errors.Is(err, ErrNoSubject) {
				t.Fatalf("Require() = %v, want ErrNoSubject", err)
			}
			if ok, err := Can(err); ok || !errors.Is(err, ErrNoSubject) {
				t.Fatalf("Can() = %v, %v; want false, ErrNoSubject", ok, err)
			}
		})
	}
}

func TestWithSubjectCopiesID(t *testing.T) {
	subject := Subject{Type: "test/account", IDs: []ID{"original"}}
	ctx := WithSubject(context.Background(), subject)
	subject.IDs[0] = "changed"

	for range 2 {
		err := Require(ctx, func(_ context.Context, got Subject) (bool, error) {
			if got.IDs[0] != "original" {
				t.Fatalf("context subject was mutated: %v", got.IDs)
			}
			got.IDs[0] = "changed"
			return true, nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
