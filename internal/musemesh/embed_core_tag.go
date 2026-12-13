//go:build musemesh_embed

package musemesh

import _ "embed"

//go:embed assets/easytier-core
var embeddedCore []byte

// EmbeddedCore returns the release-embedded easytier-core bytes.
func EmbeddedCore() []byte { return embeddedCore }
