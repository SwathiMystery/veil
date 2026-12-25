// Command veil is the single binary: "veil serve" runs the server, every
// other subcommand is the CLI of docs/SPEC.md section 10. Dispatch lives
// in internal/cli; this file only answers version and attaches the server
// composition root before handing over.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/SwathiMystery/veil/internal/app"
	"github.com/SwathiMystery/veil/internal/cli"
	"github.com/SwathiMystery/veil/internal/version"
	"github.com/SwathiMystery/veil/ui"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}

// run dispatches args. Exit codes follow section 10: 0 ok, 1 error, 2
// usage. A bare version as the first argument is answered here so it needs
// nothing from the CLI; cli.Run answers it as well (with global flags in
// front), and owns help, the usage text, the global flags and every
// subcommand so there is one copy of each. The composition root is
// installed for every command: app.Install only points cli.Wire at the
// full server wiring, which serve alone consults, so no command word scan
// is needed.
func run(args []string, stdout io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "version", "--version", "-version":
			fmt.Fprintln(stdout, "veil "+version.String())
			return 0
		}
	}
	app.Assets = ui.Files
	app.Install()
	return cli.Run(args)
}
