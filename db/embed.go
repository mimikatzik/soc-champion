// Package db содержит SQL-схему, встроенную в бинарник.
package db

import _ "embed"

//go:embed schema.sql
var Schema string
