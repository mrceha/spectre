// Package cli implements the command-line interface and subcommand routing
// for the Spectre reconnaissance framework.
package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/mrceha/spectre/pkg/output"
	"github.com/mrceha/spectre/pkg/recon"
	"github.com/mrceha/spectre/pkg/web"
)

// App represents the top-level CLI application.
type App struct {
	version string
}

// New creates a new App instance with the given version string.
func New(version string) *App {
	return &App{version: version}
}

// Run parses arguments and dispatches to the appropriate subcommand.
func (a *App) Run(args []string) error {
	if len(args) == 0 {
		a.printUsage()
		return nil
	}

	command := strings.ToLower(args[0])
	subArgs := args[1:]

	switch command {
	case "scan":
		return a.runScan(subArgs)
	case "subdomain", "sub":
		return a.runSubdomain(subArgs)
	case "dirsearch", "dir":
		return a.runDirSearch(subArgs)
	case "headers", "hdr":
		return a.runHeaders(subArgs)
	case "tech":
		return a.runTechDetect(subArgs)
	case "whois":
		return a.runWhois(subArgs)
	case "full":
		return a.runFull(subArgs)
	case "version", "-v", "--version":
		fmt.Printf("spectre v%s\n", a.version)
		return nil
	case "help", "-h", "--help":
		a.printUsage()
		return nil
	default:
		return fmt.Errorf("unknown command: %s (run 'spectre help' for usage)", command)
	}
}

func (a *App) printUsage() {
	fmt.Printf(`
   _____ ____  ______ ___________  ______
  / ___// __ \/ ____// ____/_  __// ____/
  \__ \/ /_/ / __/  / /     / /  / __/   
 ___/ / ____/ /___ / /___  / /  / /___   
/____/_/   /_____/ \____/ /_/  /_____/   
                                  v%s

Modular Reconnaissance Framework

COMMANDS:
  scan        <target> [flags]     TCP port scan with service detection
  subdomain   <domain> [flags]     Subdomain enumeration via DNS
  dirsearch   <url>    [flags]     Directory & file bruteforcing
  headers     <url>    [flags]     HTTP security header analysis
  tech        <url>    [flags]     Technology stack detection
  whois       <domain> [flags]     WHOIS domain information lookup
  full        <target> [flags]     Run all modules against a target

FLAGS (global):
  --timeout <seconds>              Request timeout (default: 5)
  --threads <count>                Concurrent workers (default: 50)
  --output  <file>                 Write results to file
  --json                           Output as JSON
  --quiet                          Suppress banner and progress

EXAMPLES:
  spectre scan 192.168.1.1 --ports 1-1024
  spectre subdomain example.com --wordlist subs.txt
  spectre dirsearch https://example.com --threads 100
  spectre headers https://example.com
  spectre full example.com --json --output report.json

`, a.version)
}

// newContext creates a cancellable context that responds to interrupt signals.
func newContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	go func() {
		select {
		case <-sigCh:
			fmt.Fprintln(os.Stderr, "\n[!] Interrupted, shutting down...")
			cancel()
		case <-ctx.Done():
		}
		signal.Stop(sigCh)
	}()
	return ctx, cancel
}

// parseGlobalFlags extracts common flags from arguments.
// Returns remaining positional args and parsed options.
func parseGlobalFlags(args []string) (target string, opts globalOpts, err error) {
	opts = globalOpts{
		timeout: 5 * time.Second,
		threads: 50,
		format:  output.FormatTable,
	}

	positional := []string{}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--timeout":
			i++
			if i >= len(args) {
				return "", opts, errors.New("--timeout requires a value")
			}
			d, err := time.ParseDuration(args[i] + "s")
			if err != nil {
				return "", opts, fmt.Errorf("invalid timeout: %s", args[i])
			}
			opts.timeout = d
		case "--threads":
			i++
			if i >= len(args) {
				return "", opts, errors.New("--threads requires a value")
			}
			fmt.Sscanf(args[i], "%d", &opts.threads)
			if opts.threads < 1 {
				opts.threads = 1
			}
		case "--output":
			i++
			if i >= len(args) {
				return "", opts, errors.New("--output requires a value")
			}
			opts.outputFile = args[i]
		case "--json":
			opts.format = output.FormatJSON
		case "--quiet", "-q":
			opts.quiet = true
		case "--ports", "-p":
			i++
			if i >= len(args) {
				return "", opts, errors.New("--ports requires a value")
			}
			opts.ports = args[i]
		case "--wordlist", "-w":
			i++
			if i >= len(args) {
				return "", opts, errors.New("--wordlist requires a value")
			}
			opts.wordlist = args[i]
		default:
			if strings.HasPrefix(args[i], "-") {
				return "", opts, fmt.Errorf("unknown flag: %s", args[i])
			}
			positional = append(positional, args[i])
		}
	}

	if len(positional) == 0 {
		return "", opts, errors.New("target is required")
	}
	return positional[0], opts, nil
}

type globalOpts struct {
	timeout    time.Duration
	threads    int
	outputFile string
	format     output.Format
	quiet      bool
	ports      string
	wordlist   string
}

// -- Subcommand Handlers ------------------------------------------------------

func (a *App) runScan(args []string) error {
	target, opts, err := parseGlobalFlags(args)
	if err != nil {
		return err
	}

	ctx, cancel := newContext()
	defer cancel()

	portSpec := opts.ports
	if portSpec == "" {
		portSpec = "1-1024"
	}

	scanner := recon.NewPortScanner(recon.PortScanConfig{
		Timeout: opts.timeout,
		Workers: opts.threads,
	})

	if !opts.quiet {
		fmt.Printf("[*] Port scan: %s (ports: %s, threads: %d)\n", target, portSpec, opts.threads)
	}

	results, err := scanner.Scan(ctx, target, portSpec)
	if err != nil {
		return err
	}

	return output.Render(results, opts.format, opts.outputFile)
}

func (a *App) runSubdomain(args []string) error {
	target, opts, err := parseGlobalFlags(args)
	if err != nil {
		return err
	}

	ctx, cancel := newContext()
	defer cancel()

	enum := recon.NewSubdomainEnumerator(recon.SubdomainConfig{
		Timeout:  opts.timeout,
		Workers:  opts.threads,
		Wordlist: opts.wordlist,
	})

	if !opts.quiet {
		fmt.Printf("[*] Subdomain enumeration: %s (threads: %d)\n", target, opts.threads)
	}

	results, err := enum.Enumerate(ctx, target)
	if err != nil {
		return err
	}

	return output.Render(results, opts.format, opts.outputFile)
}

func (a *App) runDirSearch(args []string) error {
	target, opts, err := parseGlobalFlags(args)
	if err != nil {
		return err
	}

	ctx, cancel := newContext()
	defer cancel()

	ds := web.NewDirSearcher(web.DirSearchConfig{
		Timeout:  opts.timeout,
		Workers:  opts.threads,
		Wordlist: opts.wordlist,
	})

	if !opts.quiet {
		fmt.Printf("[*] Directory search: %s (threads: %d)\n", target, opts.threads)
	}

	results, err := ds.Search(ctx, target)
	if err != nil {
		return err
	}

	return output.Render(results, opts.format, opts.outputFile)
}

func (a *App) runHeaders(args []string) error {
	target, opts, err := parseGlobalFlags(args)
	if err != nil {
		return err
	}

	ctx, cancel := newContext()
	defer cancel()

	analyzer := web.NewHeaderAnalyzer(web.HeaderConfig{
		Timeout: opts.timeout,
	})

	if !opts.quiet {
		fmt.Printf("[*] Security header analysis: %s\n", target)
	}

	results, err := analyzer.Analyze(ctx, target)
	if err != nil {
		return err
	}

	return output.Render(results, opts.format, opts.outputFile)
}

func (a *App) runTechDetect(args []string) error {
	target, opts, err := parseGlobalFlags(args)
	if err != nil {
		return err
	}

	ctx, cancel := newContext()
	defer cancel()

	detector := web.NewTechDetector(web.TechConfig{
		Timeout: opts.timeout,
	})

	if !opts.quiet {
		fmt.Printf("[*] Technology detection: %s\n", target)
	}

	results, err := detector.Detect(ctx, target)
	if err != nil {
		return err
	}

	return output.Render(results, opts.format, opts.outputFile)
}

func (a *App) runWhois(args []string) error {
	target, opts, err := parseGlobalFlags(args)
	if err != nil {
		return err
	}

	ctx, cancel := newContext()
	defer cancel()

	client := recon.NewWhoisClient(recon.WhoisConfig{
		Timeout: opts.timeout,
	})

	if !opts.quiet {
		fmt.Printf("[*] WHOIS lookup: %s\n", target)
	}

	results, err := client.Lookup(ctx, target)
	if err != nil {
		return err
	}

	return output.Render(results, opts.format, opts.outputFile)
}

func (a *App) runFull(args []string) error {
	target, opts, err := parseGlobalFlags(args)
	if err != nil {
		return err
	}

	if !opts.quiet {
		fmt.Printf("[*] Full reconnaissance: %s\n\n", target)
	}

	modules := []struct {
		name string
		fn   func([]string) error
	}{
		{"WHOIS Lookup", a.runWhois},
		{"Subdomain Enumeration", a.runSubdomain},
		{"Port Scan", a.runScan},
		{"Header Analysis", a.runHeaders},
		{"Technology Detection", a.runTechDetect},
	}

	// Re-inject quiet flag plus the target
	subArgs := append([]string{target, "--quiet"}, args[1:]...)

	for i, mod := range modules {
		if !opts.quiet {
			fmt.Printf("── [%d/%d] %s ──\n", i+1, len(modules), mod.name)
		}
		if err := mod.fn(subArgs); err != nil {
			fmt.Fprintf(os.Stderr, "  [!] %s failed: %v\n", mod.name, err)
			// Continue with remaining modules
		}
		fmt.Println()
	}

	return nil
}
