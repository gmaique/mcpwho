// Command mcpwho is an identity-attributing reverse proxy for MCP servers.
package main

import (
	"os"

	"github.com/gmaique/mcpwho/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
