package domain

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-eventstream-golib"
)

// Every eventstream.Event the service builds states its Keep, so that a new event cannot be
// published without one.
func TestEveryPublishedEventHasAKeep(t *testing.T) {
	if keepUserDeleted != eventstream.KeepForever {
		t.Errorf("UserDeleted is kept %q; consumers rebuild their state from it", keepUserDeleted)
	}
	built := 0
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			typ, ok := lit.Type.(*ast.SelectorExpr)
			if !ok || typ.Sel.Name != "Event" {
				return true
			}
			if pkg, ok := typ.X.(*ast.Ident); !ok || pkg.Name != "eventstream" {
				return true
			}
			built++
			for _, el := range lit.Elts {
				if kv, ok := el.(*ast.KeyValueExpr); ok {
					if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "Keep" {
						return true
					}
				}
			}
			t.Errorf("%s: an eventstream.Event without Keep", path)
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if built != len(published) {
		t.Errorf("the service builds %d events, and published lists %d: list a new one there (allowedevents_test.go)", built, len(published))
	}
}
