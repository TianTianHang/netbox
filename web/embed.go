// Package web embeds the single-file Web console into the netboxd binary.
package web

import _ "embed"

//go:embed index.html
var IndexHTML []byte
