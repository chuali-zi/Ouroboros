// Package config contains the built-in, entirely synthetic scenario.
package config

import _ "embed"

//go:embed workshop.json
var Workshop []byte
