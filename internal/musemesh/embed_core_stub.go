//go:build !musemesh_embed

package musemesh

// EmbeddedCore returns nil in dev builds (no embedded core).
func EmbeddedCore() []byte { return nil }
