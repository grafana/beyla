package syntax

import (
	"go.opentelemetry.io/obi/internal/third_party/legacyglob/syntax/ast"
	"go.opentelemetry.io/obi/internal/third_party/legacyglob/syntax/lexer"
)

func Parse(s string) (*ast.Node, error) {
	return ast.Parse(lexer.NewLexer(s))
}

func Special(b byte) bool {
	return lexer.Special(b)
}
