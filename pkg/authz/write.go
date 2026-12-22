package authz

import (
	"context"
	"fmt"
	"maps"
	"slices"
)

// Relationship describes a direct tuple.
type Relationship struct {
	Resource Resource
	Relation Relation
	Subject  Resource
}

// Exists checks for the exact stored tuple without evaluating permissions.
func (r Relationship) Exists(ctx context.Context) (bool, error) {
	return GetEngine(ctx).RelationshipExists(ctx, r)
}

type RelationUpdate struct {
	Relationship
	Present bool
}

// Mutation is validated and applied only when passed to Write.
type Mutation struct {
	updates []RelationUpdate
	err     error
}

func (r Relationship) Touch() Mutation {
	return Mutation{updates: []RelationUpdate{{Relationship: r, Present: true}}}
}

func (r Relationship) Delete() Mutation {
	return Mutation{updates: []RelationUpdate{{Relationship: r}}}
}

// Write sends all changes in one request and returns its revision.
func Write(ctx context.Context, changes ...Mutation) (Revision, error) {
	// Несколько изменений могут ссылаться на одну связь. SpiceDB принимает
	// её только один раз, а порядок противоречивых операций не определяет.
	seen := make(map[Relationship]bool)
	var updates []RelationUpdate
	for _, change := range changes {
		if change.err != nil {
			return "", change.err
		}
		for _, update := range change.updates {
			if present, ok := seen[update.Relationship]; ok {
				if present != update.Present {
					return "", fmt.Errorf("conflicting changes for relation %q", update.Relation)
				}
				continue
			}
			seen[update.Relationship] = update.Present
			updates = append(updates, update)
		}
	}
	if len(updates) == 0 {
		return "", ErrNoInput
	}

	return GetEngine(ctx).WriteRelations(ctx, updates)
}

// RelationSet binds stable keys to relationships owned by a single replacement.
type RelationSet[K ~string, R any] struct {
	members map[K]func(R) Relationship
}

// MustBind pairs catalog keys with same-named relations at initialization.
// Unlisted relations are outside the set and are never modified by Replace.
func MustBind[K, L ~string, R any](keys []K, relations map[L]func(R) Relationship) RelationSet[K, R] {
	members := make(map[K]func(R) Relationship, len(keys))
	for _, key := range keys {
		build := relations[L(key)]
		if build == nil {
			panic(fmt.Sprintf("authz: missing wildcard relation for %q", key))
		}
		members[key] = build
	}
	return RelationSet[K, R]{members: members}
}

func (s RelationSet[K, R]) Keys() []K { return slices.Sorted(maps.Keys(s.members)) }

// Replace touches selected keys and deletes the rest. An empty selection clears the set.
func (s RelationSet[K, R]) Replace(resource R, keys []K) Mutation {
	selected := make(map[K]bool, len(keys))
	for _, key := range keys {
		if s.members[key] == nil {
			return Mutation{err: fmt.Errorf("unknown relation key %q", key)}
		}
		selected[key] = true
	}
	updates := make([]RelationUpdate, 0, len(s.members))
	for _, key := range s.Keys() {
		updates = append(updates, RelationUpdate{Relationship: s.members[key](resource), Present: selected[key]})
	}
	return Mutation{updates: updates}
}
