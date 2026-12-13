// Package cli implements the vuzol command line: serve, validate and version.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
)

// Exit codes.
const (
	exitOK    = 0
	exitError = 1 // the command ran and failed
	exitUsage = 2 // the command line itself is wrong
)

const usage = `Usage: vuzol <command> [flags]

Commands:
  serve      run the MCP security proxy over stdio
  validate   check config.yaml, secrets and regexes without starting servers
  version    print the vuzol version

Run "vuzol <command> -h" for the flags of a command.
`

// Run executes one vuzol command and returns the process exit code.
// args are the arguments after the program name (os.Args[1:]).
//
// stdout is only written by validate, version and help: in serve mode stdout
// carries the MCP protocol, so every message goes to stderr.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, usage)
		return exitUsage
	}

	switch args[0] {
	case "serve":
		path, code, ok := parseConfigFlag("serve", args[1:], stderr)
		if !ok {
			return code
		}
		if err := serve(ctx, path, stderr); err != nil {
			return fail(stderr, err)
		}
		return exitOK

	case "validate":
		path, code, ok := parseConfigFlag("validate", args[1:], stderr)
		if !ok {
			return code
		}
		summary, err := validate(path)
		if err != nil {
			return fail(stderr, err)
		}
		_, _ = fmt.Fprintln(stdout, summary)
		return exitOK

	case "version":
		if len(args) > 1 {
			_, _ = fmt.Fprintf(stderr, "vuzol: version takes no arguments, got %q\n", args[1:])
			return exitUsage
		}
		_, _ = fmt.Fprintln(stdout, "vuzol", Version)
		return exitOK

	case "help", "-h", "-help", "--help":
		_, _ = fmt.Fprint(stdout, usage)
		return exitOK

	default:
		_, _ = fmt.Fprintf(stderr, "vuzol: unknown command %q\n\n%s", args[0], usage)
		return exitUsage
	}
}

// parseConfigFlag parses the flags shared by serve and validate. ok is false
// when the command must stop; code is then the exit code to return.
// An empty path means the default location (config.Load resolves it).
func parseConfigFlag(name string, args []string, stderr io.Writer) (path string, code int, ok bool) {
	fs := flag.NewFlagSet("vuzol "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&path, "config", "", "path to config.yaml (default ~/.config/vuzol/config.yaml)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return "", exitOK, false
		}
		// flag already printed the error and the usage to stderr.
		return "", exitUsage, false
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "vuzol %s: unexpected arguments %q\n", name, fs.Args())
		return "", exitUsage, false
	}
	return path, exitOK, true
}

func fail(stderr io.Writer, err error) int {
	_, _ = fmt.Fprintf(stderr, "vuzol: %v\n", err)
	return exitError
}
