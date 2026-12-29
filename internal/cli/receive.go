package cli

import (
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
)

func newReceiveCmd(global *GlobalOptions, out, errOut io.Writer, runner Runner) *cobra.Command {
	var (
		once       bool
		maxSizeRaw string
		maxTotRaw  string
		overwrite  bool
		saveText   bool
	)

	cmd := &cobra.Command{
		Use:   "receive [dir]",
		Short: "Receive files and text snippets from another device into a local folder",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 1 {
				return UsageErrorf("receive accepts at most 1 destination directory, got %d", len(args))
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			g, err := finalizeGlobalOptions(cmd, *global)
			if err != nil {
				return err
			}

			dir := "."
			if len(args) == 1 {
				dir = args[0]
			}
			info, err := os.Stat(dir)
			if err != nil {
				return UsageError(fmt.Errorf("destination directory %q: %w", dir, err))
			}
			if !info.IsDir() {
				return UsageErrorf("destination %q is not a directory", dir)
			}

			maxSize, err := ParseByteSize(maxSizeRaw)
			if err != nil {
				return UsageError(fmt.Errorf("invalid --max-size: %w", err))
			}
			maxTotal, err := ParseByteSize(maxTotRaw)
			if err != nil {
				return UsageError(fmt.Errorf("invalid --max-total: %w", err))
			}

			rep := NewReporter(out, errOut, g.JSON, g.Quiet)
			return runner.RunReceive(cmd.Context(), ReceiveOptions{
				Global:    g,
				Dir:       dir,
				Once:      once,
				MaxSize:   maxSize,
				MaxTotal:  maxTotal,
				Overwrite: overwrite,
				SaveText:  saveText,
			}, rep)
		},
	}

	f := cmd.Flags()
	f.BoolVar(&once, "once", false, "Exit automatically after one completed file or upload batch")
	f.StringVar(&maxSizeRaw, "max-size", defaultMaxFileSize, "Maximum allowed size per uploaded file (e.g. 5GiB, 500MB, 0 for unlimited)")
	f.StringVar(&maxTotRaw, "max-total", "0", "Maximum total bytes received during session (0 for unlimited)")
	f.BoolVar(&overwrite, "overwrite", false, "Overwrite existing files instead of auto-renaming collisions")
	f.BoolVar(&saveText, "save-text", false, "Save incoming text snippets to timestamped .txt files in addition to printing them")

	return cmd
}
