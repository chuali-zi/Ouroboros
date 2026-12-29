// Package config embeds the built-in synthetic Helios Cloud Ops scenario.
package config

import _ "embed"

//go:embed default.json
var Default []byte
