package authz

// AssignablePermission describes a relation exposed as a configurable permission.
type AssignablePermission[R ~string] struct {
	Code        R
	Description string
}
