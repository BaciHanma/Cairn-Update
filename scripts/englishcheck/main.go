// englishcheck scans product-owned Go literals. Compatibility exceptions are
// exact hashes with explanations; comments and historical test inputs are not UI.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
)

func main() {
	allowed := map[string]string{}
	raw, err := os.ReadFile("scripts/englishcheck/compatibility.json")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err = json.Unmarshal(raw, &allowed); err != nil {
		panic(err)
	}
	count := 0
	err = filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "data", "web", "scripts":
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			l, ok := n.(*ast.BasicLit)
			if !ok || l.Kind != token.STRING {
				return true
			}
			s, e := strconv.Unquote(l.Value)
			if e != nil {
				return true
			}
			for _, r := range s {
				if unicode.Is(unicode.Han, r) {
					sum := sha256.Sum256([]byte(s))
					key := filepath.ToSlash(path) + ":" + hex.EncodeToString(sum[:])
					if strings.TrimSpace(allowed[key]) == "" {
						fmt.Printf("%s: untranslated product string (exception key %s)\n", fset.Position(l.Pos()), key)
						count++
					}
					break
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if count > 0 {
		os.Exit(1)
	}
	fmt.Println("English check passed: Go runtime strings (exact compatibility exceptions applied).")
}
