// entire-redact: runs Entire CLI's redaction pipeline (github.com/entireio/cli/redact,
// redact.String: entropy, Betterleaks patterns, provider prefixes, credentialed URIs,
// DB connection strings, custom rules, shell-stdin literals, bounded credential values)
// over every text file under a directory and prints {relative path: redacted text} as JSON.
// Offline: redact.String does not include Entire's network-backed privacy-filter layer.
package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"

	"github.com/entireio/cli/redact"
)

func version() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if d.Path == "github.com/entireio/cli" {
				return d.Version
			}
		}
	}
	return "unknown"
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println(version())
		return
	}
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: entire-redact <dir> | --version")
		os.Exit(2)
	}
	root := os.Args[1]
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		switch strings.ToLower(filepath.Ext(p)) {
		case ".md", ".json", ".txt", ".log", ".toml":
		default:
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		out[rel] = redact.String(string(b))
		return nil
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
