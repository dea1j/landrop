package cli

import (
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
)

func newSendCmd(global *GlobalOptions, out, errOut io.Writer, runner Runner) *cobra.Command {
	var (
		once          bool
		includeHidden bool
		zipStore      bool
	)

	cmd := &cobra.Command{
		Use:   "send <path...>",
		Short: "Share one or more files or folders over local Wi-Fi",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) == 0 {
				return UsageErrorf("send requires at least one file or directory path")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			g, err := finalizeGlobalOptions(cmd, *global)
			if err != nil {
				return err
			}
			for _, p := range args {
				if _, statErr := os.Stat(p); statErr != nil {
					return UsageError(fmt.Errorf("cannot access path %q: %w", p, statErr))
				}
			}

			rep := NewReporter(out, errOut, g.JSON, g.Quiet)
			return runner.RunSend(cmd.Context(), SendOptions{
				Global:        g,
				Paths:         args,
				Once:          once,
				IncludeHidden: includeHidden,
				ZipStore:      zipStore,
			}, rep)
		},
	}

	f := cmd.Flags()
	f.BoolVar(&once, "once", false, "Exit automatically after one completed download")
	f.BoolVar(&includeHidden, "include-hidden", false, "Include dotfiles when sharing a directory")
	f.BoolVar(&zipStore, "zip-store", false, "Store all ZIP entries without compression for maximum LAN throughput")

	return cmd
}
