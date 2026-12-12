package main

import (
	_ "embed"
	"fmt"
	"os"

	"github.com/grafana/beyla/sdk/packaging/installer/internal/installer"
)

//go:embed payload.tar.gz
var archive []byte

//go:embed release.json
var releaseJSON []byte

func main() {
	if err := installer.Run(os.Args[1:], archive, releaseJSON, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
