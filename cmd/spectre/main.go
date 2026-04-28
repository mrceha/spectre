// Package main provides the CLI entry point for the Spectre reconnaissance framework.
package main

import (
	"fmt"
	"os"

	"github.com/mrceha/spectre/internal/cli"
)

const version = "1.0.0"

func main() {
	app := cli.New(version)
	if err := app.Run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
