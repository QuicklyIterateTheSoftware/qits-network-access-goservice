// Package docs embeds the service's committed OpenAPI document.
package docs

import _ "embed"

// OpenAPI is the committed OpenAPI 3.1 YAML document (docs/openapi.yml).
//
//go:embed openapi.yml
var OpenAPI []byte
