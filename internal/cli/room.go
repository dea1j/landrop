package cli

import (
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
)

func newRoomCmd(global *GlobalOptions, out, errOut io.Writer, runner Runner) *cobra.Command {
	var (
		dir           string
		maxSizeRaw    string
		maxTotRaw     string
		maxTextRaw    string
		maxItems      int
		overwrite     bool
		includeHidden bool
		openBrowser   bool
	)

	cmd := &cobra.Command{
		Use:   "room [path...]",
		Short: "Start a two-way live LAN dropzone for files and text snippets",
		RunE: func(cmd *cobra.Command, args []string) error {
			g, err := finalizeGlobalOptions(cmd, *global)
			if err != nil {
				return err
			}

			if dir != "" {
				info, statErr := os.Stat(dir)
				if statErr != nil {
					return UsageError(fmt.Errorf("room directory %q: %w", dir, statErr))
				}
				if !info.IsDir() {
					return UsageErrorf("room --dir %q is not a directory", dir)
				}
			}

			for _, p := range args {
				if _, statErr := os.Stat(p); statErr != nil {
					return UsageError(fmt.Errorf("cannot access path %q: %w", p, statErr))
				}
			}

			maxSize, err := ParseByteSize(maxSizeRaw)
			if err != nil {
				return UsageError(fmt.Errorf("invalid --max-size: %w", err))
			}
			maxTotal, err := ParseByteSize(maxTotRaw)
			if err != nil {
				return UsageError(fmt.Errorf("invalid --max-total: %w", err))
			}
			maxText, err := ParseByteSize(maxTextRaw)
			if err != nil {
				return UsageError(fmt.Errorf("invalid --max-text-size: %w", err))
			}
			if maxItems <= 0 {
				return UsageErrorf("invalid --max-items %d: must be > 0", maxItems)
			}

			rep := NewReporter(out, errOut, g.JSON, g.Quiet)
			return runner.RunRoom(cmd.Context(), RoomOptions{
				Global:        g,
				Dir:           dir,
				InitialPaths:  args,
				MaxSize:       maxSize,
				MaxTotal:      maxTotal,
				MaxItems:      maxItems,
				MaxTextSize:   maxText,
				Overwrite:     overwrite,
				IncludeHidden: includeHidden,
				OpenBrowser:   openBrowser,
			}, rep)
		},
	}

	f := cmd.Flags()
	f.StringVar(&dir, "dir", "", "Persist uploaded room files into this directory (default uses an ephemeral temp dir deleted on exit)")
	f.StringVar(&maxSizeRaw, "max-size", defaultMaxFileSize, "Maximum allowed size per uploaded file")
	f.StringVar(&maxTotRaw, "max-total", defaultRoomMaxSize, "Maximum total storage used by room uploads")
	f.StringVar(&maxTextRaw, "max-text-size", defaultRoomMaxText, "Maximum allowed size per text snippet")
	f.IntVar(&maxItems, "max-items", defaultRoomItems, "Maximum number of items kept in the room feed")
	f.BoolVar(&overwrite, "overwrite", false, "Overwrite existing files when --dir is set instead of auto-renaming")
	f.BoolVar(&includeHidden, "include-hidden", false, "Include dotfiles when seeding the room with a directory")
	f.BoolVar(&openBrowser, "open", false, "Automatically open the room UI in your local browser")

	return cmd
}
