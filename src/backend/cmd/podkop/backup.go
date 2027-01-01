package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/prohod/prohod/src/backend/api"
	"github.com/prohod/prohod/src/backend/migrate"
	"github.com/prohod/prohod/src/backend/model"
	"github.com/prohod/prohod/src/backend/uci"
	"github.com/spf13/cobra"
)

var (
	backupExportFile string

	backupImportApply    bool
	backupImportSource   string
	backupImportNoReload bool
	backupImportFile     string
	backupImportFromFile string
	backupImportSocket   string
)

var commandExportConfig = &cobra.Command{
	Use:   "export_config",
	Short: "Print the current Prohod UCI settings as text (contains secrets)",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		data, err := os.ReadFile(backupExportFile)
		if err != nil {
			return err
		}
		_, err = cmd.OutOrStdout().Write(data)
		return err
	},
}

var commandImportConfig = &cobra.Command{
	Use:   "import_config",
	Short: "Preview (default) or --apply Prohod/Podkop/Forkop UCI settings from stdin (or --from-file); failed apply rolls back",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		var content []byte
		var err error
		if backupImportFromFile != "" {
			content, err = os.ReadFile(backupImportFromFile)
		} else {
			content, err = io.ReadAll(io.LimitReader(cmd.InOrStdin(), migrate.MaxImportContentBytes+1))
		}
		if err != nil {
			return err
		}
		validate := func(parsed *uci.Package) error {
			_, err := model.Load(parsed)
			return err
		}
		res, err := migrate.ApplyImport(migrate.ImportApplyOptions{
			ConfigFile: backupImportFile,
			Source:     backupImportSource,
			Apply:      backupImportApply,
			SkipReload: backupImportNoReload,
			ApplyFn: func() (bool, string, error) {
				client := api.Client{Path: backupImportSocket}
				result, err := client.Apply()
				if err != nil {
					return false, "", err
				}
				if result == nil {
					return false, "the backend gave no apply result", nil
				}
				return result.OK, result.Message, nil
			},
		}, content, validate)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetEscapeHTML(false)
		if err := enc.Encode(res); err != nil {
			return err
		}
		if !res.OK {
			return errors.New(res.Message)
		}
		return nil
	},
}

func init() {
	commandExportConfig.Flags().StringVar(&backupExportFile, "file", "/etc/config/svoboda", "Prohod UCI settings file to export")
	mainCommand.AddCommand(commandExportConfig)

	commandImportConfig.Flags().BoolVar(&backupImportApply, "apply", false, "Replace settings after backup and apply on the running daemon (default is a dry-run preview)")
	commandImportConfig.Flags().StringVar(&backupImportSource, "source", "auto", "Source format: auto, prohod, podkop or forkop")
	commandImportConfig.Flags().BoolVar(&backupImportNoReload, "no-reload", false, "With --apply: write settings and backup but do not ask the running backend to apply")
	commandImportConfig.Flags().StringVar(&backupImportFile, "file", "/etc/config/svoboda", "Destination Prohod UCI settings file")
	commandImportConfig.Flags().StringVar(&backupImportFromFile, "from-file", "", "Read source UCI from a router file path instead of stdin")
	commandImportConfig.Flags().StringVar(&backupImportSocket, "socket", api.SocketPath, "Control socket of the running Prohod daemon")
	mainCommand.AddCommand(commandImportConfig)
}
