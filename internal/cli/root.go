package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"time"

	"github.com/spf13/cobra"
)

// Build metadata injected at link time via -ldflags.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

const (
	defaultIdleTimeout = 30 * time.Minute
	defaultMaxFileSize = "5GiB"
	defaultRoomMaxSize = "10GiB"
	defaultRoomMaxText = "1MiB"
	defaultRoomItems   = 200
)

// GlobalOptions holds flags shared across subcommands.
type GlobalOptions struct {
	Host          string
	InterfaceName string
	Port          int
	PortExplicit  bool
	PIN           string
	PINEnabled    bool
	Timeout       time.Duration
	NoQR          bool
	ASCIIQR       bool
	InvertQR      bool
	JSON          bool
	Quiet         bool
}

// SendOptions holds validated options for `landrop send`.
type SendOptions struct {
	Global        GlobalOptions
	Paths         []string
	Once          bool
	IncludeHidden bool
	ZipStore      bool
}

// ReceiveOptions holds validated options for `landrop receive`.
type ReceiveOptions struct {
	Global    GlobalOptions
	Dir       string
	Once      bool
	MaxSize   int64
	MaxTotal  int64
	Overwrite bool
	SaveText  bool
}

// RoomOptions holds validated options for `landrop room`.
type RoomOptions struct {
	Global        GlobalOptions
	Dir           string
	InitialPaths  []string
	MaxSize       int64
	MaxTotal      int64
	MaxItems      int
	MaxTextSize   int64
	Overwrite     bool
	IncludeHidden bool
	OpenBrowser   bool
}

// Runner executes validated mode configurations. Replaced with the real HTTP
// server implementation in Slice 3B and mockable in CLI unit tests.
type Runner interface {
	RunSend(ctx context.Context, opts SendOptions, rep *Reporter) error
	RunReceive(ctx context.Context, opts ReceiveOptions, rep *Reporter) error
	RunRoom(ctx context.Context, opts RoomOptions, rep *Reporter) error
}

// ErrServerNotWired is returned by the Slice 1B placeholder runner before Slice 3 integrates internal/server.
var ErrServerNotWired = errors.New("HTTP server engine is not yet wired (scheduled for Slice 3)")

type stubRunner struct{}

func (stubRunner) RunSend(context.Context, SendOptions, *Reporter) error { return ErrServerNotWired }
func (stubRunner) RunReceive(context.Context, ReceiveOptions, *Reporter) error {
	return ErrServerNotWired
}
func (stubRunner) RunRoom(context.Context, RoomOptions, *Reporter) error { return ErrServerNotWired }

// Execute parses args and runs the selected landrop command.
func Execute(ctx context.Context, args []string, out, errOut io.Writer) error {
	return ExecuteWithRunner(ctx, args, out, errOut, stubRunner{})
}

// ExecuteWithRunner parses args and dispatches to runner.
func ExecuteWithRunner(ctx context.Context, args []string, out, errOut io.Writer, runner Runner) error {
	normalized := normalizeShorthandArgs(args, os.Stat)
	cmd := NewRootCmd(out, errOut, runner) //nolint:contextcheck // Cobra propagates ctx to subcommand RunE via ExecuteContext.
	cmd.SetArgs(normalized)

	if err := cmd.ExecuteContext(ctx); err != nil {
		// Map Cobra flag/argument parse failures cleanly to ExitUsage (code 2).
		var exitErr *ExitError
		if !errors.As(err, &exitErr) && isCobraUsageErr(err) {
			err = UsageError(err)
		}
		return err
	}
	return nil
}

// NewRootCmd constructs the Cobra root command and all subcommands.
func NewRootCmd(out, errOut io.Writer, runner Runner) *cobra.Command {
	if runner == nil {
		runner = stubRunner{}
	}

	var global GlobalOptions

	root := &cobra.Command{
		Use:           "landrop",
		Short:         "Zero-cloud local Wi-Fi file, folder, and text transfer tool",
		Long:          "landrop transfers files, folders, and text snippets over your local Wi-Fi using an ephemeral HTTP server and a terminal QR code.",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}

	root.SetOut(out)
	root.SetErr(errOut)

	pf := root.PersistentFlags()
	pf.StringVar(&global.Host, "host", "", "Override advertised LAN IP or hostname")
	pf.StringVar(&global.InterfaceName, "interface", "", "Network interface to use for LAN IP detection (e.g. en0, wlan0)")
	pf.IntVarP(&global.Port, "port", "p", 8080, "TCP port to listen on (defaults to 8080 with automatic free-port fallback)")
	pf.StringVar(&global.PIN, "pin", "", "Require a PIN to access the session (auto-generates 6 digits if no value given)")
	if pinFlag := pf.Lookup("pin"); pinFlag != nil {
		pinFlag.NoOptDefVal = "auto"
	}
	pf.DurationVar(&global.Timeout, "timeout", defaultIdleTimeout, "Idle auto-shutdown duration (0 disables)")
	pf.BoolVar(&global.NoQR, "no-qr", false, "Suppress terminal QR code rendering")
	pf.BoolVar(&global.ASCIIQR, "ascii-qr", false, "Render QR code using plain ASCII characters")
	pf.BoolVar(&global.InvertQR, "invert-qr", false, "Invert QR code colors for light-background terminals")
	pf.BoolVar(&global.JSON, "json", false, "Emit structured NDJSON events to stdout")
	pf.BoolVarP(&global.Quiet, "quiet", "q", false, "Minimal output (print URL only)")

	root.AddCommand(
		newSendCmd(&global, out, errOut, runner),
		newReceiveCmd(&global, out, errOut, runner),
		newRoomCmd(&global, out, errOut, runner),
		newVersionCmd(&global, out),
	)

	return root
}

func finalizeGlobalOptions(cmd *cobra.Command, g GlobalOptions) (GlobalOptions, error) {
	if cmd.Flags().Changed("port") {
		g.PortExplicit = true
		if g.Port < 0 || g.Port > 65535 {
			return g, UsageErrorf("invalid --port %d: must be between 0 and 65535", g.Port)
		}
	}
	if cmd.Flags().Changed("pin") {
		g.PINEnabled = true
	}
	if g.Timeout < 0 {
		return g, UsageErrorf("invalid --timeout %s: must be >= 0", g.Timeout)
	}
	return g, nil
}

func newVersionCmd(global *GlobalOptions, out io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print build version information",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if global.JSON {
				payload := map[string]string{
					"version":    Version,
					"commit":     Commit,
					"date":       Date,
					"go_version": runtime.Version(),
					"os":         runtime.GOOS,
					"arch":       runtime.GOARCH,
				}
				enc := json.NewEncoder(out)
				enc.SetEscapeHTML(false)
				return enc.Encode(payload)
			}
			_, err := fmt.Fprintf(out, "landrop %s (commit %s, built %s, %s %s/%s)\n",
				Version, Commit, Date, runtime.Version(), runtime.GOOS, runtime.GOARCH)
			return err
		},
	}
}

var knownSubcommands = map[string]struct{}{
	"send":             {},
	"receive":          {},
	"room":             {},
	"version":          {},
	"help":             {},
	"completion":       {},
	"__complete":       {},
	"__completeNoDesc": {},
}

// normalizeShorthandArgs rewrites `landrop <existing-path> ...` into `landrop send <existing-path> ...`
// while leaving unknown subcommand typos (e.g. `landrop sent`) untouched so Cobra reports a usage error.
func normalizeShorthandArgs(args []string, statFn func(string) (os.FileInfo, error)) []string {
	if len(args) == 0 {
		return args
	}

	firstPosIdx := findFirstPositionalArg(args)
	if firstPosIdx < 0 {
		return args
	}

	first := args[firstPosIdx]
	if _, known := knownSubcommands[first]; known {
		return args
	}

	if _, err := statFn(first); err != nil {
		return args
	}

	out := make([]string, 0, len(args)+1)
	out = append(out, "send")
	out = append(out, args...)
	return out
}

// findFirstPositionalArg returns the index of the first non-flag argument before "--".
func findFirstPositionalArg(args []string) int {
	flagsWithValue := map[string]struct{}{
		"--host":      {},
		"--interface": {},
		"--port":      {},
		"-p":          {},
		"--timeout":   {},
	}

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				return i + 1
			}
			return -1
		}
		if arg == "" || arg[0] != '-' || arg == "-" {
			return i
		}
		if _, takesVal := flagsWithValue[arg]; takesVal {
			i++ // skip flag value
		}
	}
	return -1
}

func isCobraUsageErr(err error) bool {
	if err == nil {
		return false
	}
	// Cobra does not export typed parse errors, so inspect common sentinel prefixes.
	msg := err.Error()
	usagePrefixes := []string{
		"unknown command",
		"unknown flag",
		"unknown shorthand flag",
		"flag needs an argument",
		"invalid argument",
		"accepts ",
		"requires at least",
		"requires at most",
	}
	for _, p := range usagePrefixes {
		if len(msg) >= len(p) && msg[:len(p)] == p {
			return true
		}
	}
	return false
}
