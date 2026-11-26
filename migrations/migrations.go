package migrations

import "embed"

// FS embeds all versioned SQL migration files into the Zel binary.
//
//go:embed *.sql
var FS embed.FS
