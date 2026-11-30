// Command vaultops identifies the foundations build. Lifecycle commands begin in M1.
package main

import (
	"fmt"
	"io"
	"os"
)

func run(args []string, out io.Writer) int {
	status := 2
	message := "Use --help for the capabilities of this build."
	if len(args) == 1 && args[0] == "--help" {
		status = 0
		message = "VaultOps M0 foundation. No lifecycle commands are available."
	}
	if _, err := fmt.Fprintln(out, message); err != nil {
		return 1
	}
	return status
}

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}
