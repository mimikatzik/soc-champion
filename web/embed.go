// Package web содержит встроенный веб-интерфейс аналитика.
package web

import "embed"

//go:embed index.html
var FS embed.FS
