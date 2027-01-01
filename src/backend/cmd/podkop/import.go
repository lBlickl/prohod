package main

import (
	"fmt"
	"os"

	"github.com/prohod/prohod/src/backend/migrate"
	"github.com/prohod/prohod/src/backend/model"
	"github.com/prohod/prohod/src/backend/uci"
	"github.com/spf13/cobra"
)

var (
	commandImportFlagForce bool
	commandImportFlagOut   string
)

// The command import_podkop: a user or the package postinst brings settings of an installed
// or removed Podkop / podkop-exp over to Prohod without touching /etc/config/podkop. The
// source defaults to /etc/config/podkop and may be named as the single argument [path].
var commandImport = &cobra.Command{
	Use:   "import_podkop [path]",
	Short: "Import Podkop UCI settings into Prohod; the source file is kept untouched",
	Args:  cobra.MaximumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		source := "/etc/config/podkop"
		if len(args) == 1 {
			source = args[0]
		}
		res, err := migrate.ImportPodkop(source, commandImportFlagOut, commandImportFlagForce, func(parsed *uci.Package) error {
			_, err := model.Load(parsed)
			return err
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "import_podkop: "+err.Error())
			os.Exit(1)
		}
		for _, note := range res.Notes {
			fmt.Println(note)
		}
		fmt.Printf("Imported %s to %s: %d rules, %d sources, %d member rows. The original settings were left unchanged at %s (mode 0600).\n",
			source, commandImportFlagOut, res.Rules, res.Sources, res.Members, source)
	},
}

func init() {
	commandImport.Flags().BoolVar(&commandImportFlagForce, "force", false, "Overwrite an existing non-empty destination settings file")
	commandImport.Flags().StringVar(&commandImportFlagOut, "out", "/etc/config/svoboda", "Destination Prohod settings file")
	mainCommand.AddCommand(commandImport)
}
