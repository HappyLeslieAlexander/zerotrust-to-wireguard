package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/HappyLeslieAlexander/zerotrust-to-wireguard/internal/access"
	"github.com/HappyLeslieAlexander/zerotrust-to-wireguard/internal/profile"
	"github.com/HappyLeslieAlexander/zerotrust-to-wireguard/internal/warp"
	"github.com/HappyLeslieAlexander/zerotrust-to-wireguard/internal/wireguard"
)

var (
	version            = "0.1.0"
	errWaitUnsupported = errors.New("poll/select wait not supported for this input")
	waitFileReadableFn = waitFileReadable // overridden in tests to exercise fallback path
)

type cliOptions struct {
	// Auth
	org      string
	email    string
	token    string
	envToken string // CF_WARP_TOKEN fallback (lower priority than explicit CLI auth flags)

	// Client identity & device metadata
	userAgent       string
	cfClientVersion string
	deviceType      string
	hostname        string
	model           string
	osVersion       string
	serial          string
	locale          string
	privateKey      string

	// Network & output
	apiBase      string
	proxyURL     string
	outPath      string
	force        bool
	listProfiles bool
	showVersion  bool

	userAgentSet      bool
	privateKeySet     bool
	tokenSet          bool
	allowInsecureHTTP bool   // test hook only
	accessBaseURL     string // test hook only
}

func main() {
	ignoreSIGPIPE()

	opts, err := parseFlags(os.Args[1:], os.Stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(2)
	}

	if opts.showVersion {
		fmt.Printf("zerotrust-to-wireguard %s\n", version)
		return
	}
	if opts.listProfiles {
		fmt.Print(profile.FormatPresets())
		return
	}

	// Read CF_WARP_TOKEN only after flag parsing so PrintDefaults never leaks secrets in --help,
	// and keep it separate from explicit --token so explicit --org/--email OTP flags win.
	opts.envToken = os.Getenv("CF_WARP_TOKEN")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, opts, os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func parseFlags(args []string, errOut io.Writer) (cliOptions, error) {
	var opts cliOptions
	fs := flag.NewFlagSet("zerotrust-to-wireguard", flag.ContinueOnError)
	fs.SetOutput(errOut)

	// Authentication (note: --token default is intentionally empty so env secrets never appear in --help)
	fs.StringVar(&opts.org, "org", "", "Cloudflare Zero Trust organization name (xxx from xxx.cloudflareaccess.com)")
	fs.StringVar(&opts.email, "email", "", "Login email for local One-time PIN (OTP) authentication")
	fs.StringVar(&opts.token, "token", "", "Zero Trust team enrollment JWT (or callback URL); fallback env: CF_WARP_TOKEN")

	// Client headers & device identity
	fs.StringVar(&opts.userAgent, "user-agent", "linux", "Client platform preset (linux|macos|windows|android|ios) or custom User-Agent")
	fs.StringVar(&opts.cfClientVersion, "cf-client-version", "", "Override CF-Client-Version header (defaults to latest version for selected User-Agent)")
	fs.StringVar(&opts.deviceType, "device-type", "", "Override registration payload device type (defaults to platform of selected User-Agent)")
	fs.StringVar(&opts.hostname, "name", "", "Custom device hostname displayed in Cloudflare Zero Trust dashboard")
	fs.StringVar(&opts.model, "model", "", "Device model reported to Cloudflare (default depends on platform)")
	fs.StringVar(&opts.osVersion, "os-version", "", "OS version string reported to Cloudflare (optional)")
	fs.StringVar(&opts.serial, "serial", "", "Device serial number reported to Cloudflare (default: random 16-char hex)")
	fs.StringVar(&opts.locale, "locale", "en_US", "Client locale reported to Cloudflare")
	fs.StringVar(&opts.privateKey, "private-key", "", "Reuse an existing base64 WireGuard private key instead of generating a new one")

	// Network & output
	fs.StringVar(&opts.apiBase, "api-base", warp.DefaultAPIBase, "Cloudflare WARP API base URL (must use https://)")
	fs.StringVar(&opts.proxyURL, "proxy", "", "HTTP/HTTPS/SOCKS5 proxy URL (defaults to HTTP_PROXY/HTTPS_PROXY env)")
	fs.StringVar(&opts.outPath, "out", "", `Output .conf file path (use "-" for stdout; default: <hostname>.conf)`)
	fs.BoolVar(&opts.force, "force", false, "Overwrite output file if it already exists")
	fs.BoolVar(&opts.listProfiles, "list-profiles", false, "Show built-in User-Agent presets and their latest CF-Client-Version values")
	fs.BoolVar(&opts.showVersion, "version", false, "Show version")

	fs.Usage = func() {
		fmt.Fprintf(errOut, `zerotrust-to-wireguard — Extract Cloudflare Zero Trust (WARP Teams) into a generic WireGuard config.

Usage:
  zerotrust-to-wireguard [flags]

Examples:
  # Interactive mode (choose OTP email login or browser SSO token paste)
  zerotrust-to-wireguard --name my-server

  # Direct OTP email login with custom hostname (defaults to latest Linux client headers)
  zerotrust-to-wireguard --org myteam --email user@example.com --name prod-node-01

  # Use a browser-obtained Team Token (supports Google/GitHub/Okta SSO)
  zerotrust-to-wireguard --token "<jwt-or-callback-url>" --name mac-workstation --user-agent macos

Flags:
`)
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return opts, err
	}
	if fs.NArg() > 0 {
		err := fmt.Errorf("unexpected positional arguments (%d extra argument(s); all options must be passed as flags)", fs.NArg())
		fmt.Fprintln(errOut, err)
		return opts, err
	}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "user-agent":
			opts.userAgentSet = true
		case "private-key":
			opts.privateKeySet = true
		case "token":
			opts.tokenSet = true
		}
	})
	return opts, nil
}

func run(ctx context.Context, opts cliOptions, stdin io.Reader, stdout, stderr io.Writer) error {
	// Pre-flight validation before any network/registration calls to avoid orphaned devices.
	if _, err := warp.ValidateAPIBase(opts.apiBase, opts.allowInsecureHTTP); err != nil {
		return err
	}
	if strings.TrimSpace(opts.org) != "" {
		if _, err := access.ValidateOrgName(opts.org); err != nil {
			return fmt.Errorf("invalid --org: %w", err)
		}
	}

	// Explicit --token="" or conflicting explicit --token + --email must fail before any network/prompt I/O.
	if opts.tokenSet && strings.TrimSpace(opts.token) == "" {
		return errors.New("invalid --token: value cannot be empty")
	}
	explicitToken := opts.tokenSet || strings.TrimSpace(opts.token) != ""
	if explicitToken && strings.TrimSpace(opts.email) != "" {
		return errors.New("conflicting authentication flags: --token cannot be combined with --email")
	}

	transport, err := buildTransport(opts.proxyURL)
	if err != nil {
		return err
	}

	// Explicit --private-key (even if empty/whitespace) must validate instead of silently generating a new key.
	var kp warp.KeyPair
	if opts.privateKeySet || opts.privateKey != "" {
		kp, err = warp.KeyPairFromPrivateKey(opts.privateKey)
	} else {
		kp, err = warp.GenerateKeyPair()
	}
	if err != nil {
		return err
	}

	reader := newLineReader(stdin)
	hasExplicitOTP := strings.TrimSpace(opts.org) != "" && strings.TrimSpace(opts.email) != ""
	hasEnvToken := strings.TrimSpace(opts.envToken) != ""
	interactive := !explicitToken && !hasExplicitOTP && !hasEnvToken

	// In interactive mode, let user pick platform/User-Agent if not explicitly passed via --user-agent.
	uaInput := opts.userAgent
	if interactive && !opts.userAgentSet {
		uaInput, err = promptDefault(ctx, reader, stderr, "Client platform / User-Agent (linux|macos|windows|android|ios or custom)", "linux")
		if err != nil {
			return err
		}
	}
	prof := profile.Resolve(uaInput, opts.cfClientVersion, opts.deviceType)

	// Determine hostname: use --name, or ask interactively when running interactively.
	hostname := strings.TrimSpace(opts.hostname)
	if hostname == "" && interactive {
		defaultHost, _ := os.Hostname()
		hostname, err = promptDefault(ctx, reader, stderr, "Custom device hostname (shown in CF Zero Trust Devices)", defaultHost)
		if err != nil {
			return err
		}
	}
	if hostname == "" {
		hostname, _ = os.Hostname()
	}
	for _, r := range hostname {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("invalid --name %q: must not contain control characters", hostname)
		}
	}

	// Normalize output target once so preflight and final delivery always agree (e.g. "--out ' - '" -> stdout).
	normalizedOut := strings.TrimSpace(opts.outPath)
	toStdout := normalizedOut == "-"
	if !toStdout {
		preflightPath := normalizedOut
		isDefaultOut := false
		if preflightPath == "" && hostname != "" {
			preflightPath = wireguard.SafeFilename(hostname, "")
			isDefaultOut = true
		}
		if preflightPath != "" {
			info, statErr := os.Stat(preflightPath)
			switch {
			case statErr == nil:
				if info.IsDir() {
					return fmt.Errorf("output path %q is a directory", preflightPath)
				}
				if !opts.force {
					if isDefaultOut {
						return fmt.Errorf("default output file %q already exists (use --out or --force to overwrite)", preflightPath)
					}
					return fmt.Errorf("output file %q already exists (use --force to overwrite)", preflightPath)
				}
			case !errors.Is(statErr, os.ErrNotExist):
				return fmt.Errorf("cannot access output path %q: %w", preflightPath, statErr)
			}
		}
	}

	// Step 1: Obtain & locally check Zero Trust Team Enrollment Token.
	teamToken, claims, err := obtainTeamToken(ctx, reader, stderr, opts, transport)
	if err != nil {
		return err
	}
	fmt.Fprintf(stderr, "[ok] Team Token local format check passed (payload/expiry only, not yet verified by Cloudflare; email: %s, issuer: %s, expires: %s)\n",
		nonEmpty(sanitizeLogField(claims.Email), "unknown"),
		nonEmpty(sanitizeLogField(claims.Issuer), "unknown"),
		time.Unix(claims.Exp, 0).Local().Format("15:04:05"))

	// Step 2: Register Zero Trust WireGuard device.
	fmt.Fprintf(stderr, "[..] Registering WireGuard device (User-Agent: %s, CF-Client-Version: %s, Hostname: %s)...\n",
		sanitizeLogField(prof.UserAgent), sanitizeLogField(prof.CFClientVersion), nonEmpty(hostname, "(default)"))

	httpClient := &http.Client{
		Timeout:   30 * time.Second,
		Transport: transport,
	}
	apiClient := warp.NewClient(opts.apiBase, prof, httpClient)
	apiClient.AllowInsecureHTTP = opts.allowInsecureHTTP

	var tokenExpiresAt time.Time
	if claims.Exp > 0 {
		tokenExpiresAt = time.Unix(claims.Exp, 0)
	}
	resp, err := apiClient.RegisterWireGuard(ctx, warp.RegisterOptions{
		TeamToken:      teamToken,
		TokenExpiresAt: tokenExpiresAt,
		PublicKey:      kp.PublicKey,
		DeviceName:     hostname,
		Model:          opts.model,
		OSVersion:      opts.osVersion,
		SerialNumber:   opts.serial,
		Locale:         opts.locale,
	})
	if err != nil {
		if errors.Is(err, warp.ErrMasquePolicy) {
			return fmt.Errorf("%w\nHint: Change Settings -> WARP Client -> Device Settings -> Tunnel Protocol to WireGuard in Cloudflare Zero Trust dashboard.", err)
		}
		return err
	}

	// Roll back the remote device if extraction or final output delivery fails.
	rollback := func(deliveryErr error) error {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if delErr := apiClient.DeleteDevice(cleanupCtx, resp.ID, resp.Account.ID, resp.Token); delErr != nil {
			return fmt.Errorf("%w (rollback failed to delete device %s: %v; please delete device %s manually in Cloudflare Zero Trust dashboard)",
				deliveryErr, resp.ID, delErr, resp.ID)
		}
		return fmt.Errorf("%w (rolled back and deleted device %s)", deliveryErr, resp.ID)
	}

	// Step 3: Extract and render generic WireGuard config.
	wgCfg, err := wireguard.Extract(resp, kp.PrivateKey)
	if err != nil {
		return rollback(err)
	}
	rendered := wgCfg.Render()

	if toStdout {
		ignoreSIGPIPE()
		if _, err := io.WriteString(stdout, rendered); err != nil {
			return rollback(fmt.Errorf("write config to stdout: %w", err))
		}
		return nil
	}

	outPath := normalizedOut
	if outPath == "" {
		outPath = wireguard.SafeFilename(nonEmpty(wgCfg.DeviceName, hostname), wgCfg.DeviceID)
	}
	if err := wireguard.WriteFile(outPath, rendered, opts.force); err != nil {
		return rollback(err)
	}

	fmt.Fprintf(stderr, `
[ok] Zero Trust WireGuard config saved to: %s %s

  Device ID:    %s
  Hostname:     %s
  Account:      %s (%s)
  Address:      %s%s
  Endpoint:     %s%s
  Reserved:     %s
  Client:       %s (%s)

Warning: The config file contains your WireGuard private key. Keep it secret.
`,
		outPath,
		wireguard.PermissionNote(),
		wgCfg.DeviceID,
		nonEmpty(wgCfg.DeviceName, hostname),
		nonEmpty(wgCfg.Organization, "-"),
		nonEmpty(wgCfg.AccountType, "team"),
		wgCfg.AddressV4,
		formatOptionalV6(wgCfg.AddressV6),
		wgCfg.Endpoint,
		formatOptionalV6(wgCfg.EndpointV6),
		nonEmpty(wgCfg.ReservedCSV(), "(none)"),
		sanitizeLogField(prof.UserAgent),
		sanitizeLogField(prof.CFClientVersion),
	)
	return nil
}

func obtainTeamToken(ctx context.Context, reader *lineReader, stderr io.Writer, opts cliOptions, transport http.RoundTripper) (string, access.TokenClaims, error) {
	// 1. Explicit --token
	if opts.tokenSet || strings.TrimSpace(opts.token) != "" {
		tok := access.CleanToken(opts.token)
		claims, err := access.ValidateEnrollmentJWT(tok, opts.org, time.Now())
		if err != nil {
			return "", access.TokenClaims{}, fmt.Errorf("invalid --token: %w", err)
		}
		return tok, claims, nil
	}

	// 2. Explicit OTP flags (--org and --email) take precedence over ambient CF_WARP_TOKEN env.
	if strings.TrimSpace(opts.org) != "" && strings.TrimSpace(opts.email) != "" {
		return runOTPLogin(ctx, reader, stderr, opts, opts.org, opts.email, transport)
	}

	// 3. Ambient CF_WARP_TOKEN env fallback when no explicit auth method was chosen.
	if strings.TrimSpace(opts.envToken) != "" {
		tok := access.CleanToken(opts.envToken)
		claims, err := access.ValidateEnrollmentJWT(tok, opts.org, time.Now())
		if err != nil {
			return "", access.TokenClaims{}, fmt.Errorf("invalid CF_WARP_TOKEN: %w", err)
		}
		return tok, claims, nil
	}

	// 4. Interactive mode: choose between OTP email login and browser SSO token paste.
	fmt.Fprintln(stderr, "Select authentication method:")
	fmt.Fprintln(stderr, "  1) Local email One-time PIN (OTP) login")
	fmt.Fprintln(stderr, "  2) Paste Team Token from browser login (supports Google/GitHub/Okta SSO)")
	choice, err := promptDefault(ctx, reader, stderr, "Choice [1/2]", "1")
	if err != nil {
		return "", access.TokenClaims{}, err
	}

	switch choice {
	case "1":
		org := strings.TrimSpace(opts.org)
		if org == "" {
			org, err = promptRequired(ctx, reader, stderr, "Zero Trust organization name (xxx from xxx.cloudflareaccess.com)")
			if err != nil {
				return "", access.TokenClaims{}, err
			}
		}
		email := strings.TrimSpace(opts.email)
		if email == "" {
			email, err = promptRequired(ctx, reader, stderr, "Login email")
			if err != nil {
				return "", access.TokenClaims{}, err
			}
		}
		return runOTPLogin(ctx, reader, stderr, opts, org, email, transport)

	case "2":
		org := strings.TrimSpace(opts.org)
		if org != "" {
			loginURL, err := access.WarpLoginURL(org)
			if err != nil {
				return "", access.TokenClaims{}, err
			}
			fmt.Fprintf(stderr, "\nOpen in browser and sign in:\n  %s\n", loginURL)
		} else {
			fmt.Fprintln(stderr, "\nOpen https://<your-org>.cloudflareaccess.com/warp in your browser and sign in.")
		}
		fmt.Fprintln(stderr, "After login, copy the team token (or com.cloudflare.warp://... callback URL) immediately (valid ~60s).")
		raw, err := promptRequired(ctx, reader, stderr, "Paste Team Token or callback URL")
		if err != nil {
			return "", access.TokenClaims{}, err
		}
		tok := access.CleanToken(raw)
		claims, err := access.ValidateEnrollmentJWT(tok, org, time.Now())
		if err != nil {
			return "", access.TokenClaims{}, fmt.Errorf("invalid Team Token: %w", err)
		}
		return tok, claims, nil

	default:
		return "", access.TokenClaims{}, fmt.Errorf("invalid authentication choice %q (expected 1 or 2)", choice)
	}
}

func runOTPLogin(ctx context.Context, reader *lineReader, stderr io.Writer, opts cliOptions, org, email string, transport http.RoundTripper) (string, access.TokenClaims, error) {
	sess, err := access.NewOTPSession(org, transport)
	if err != nil {
		return "", access.TokenClaims{}, err
	}
	if opts.accessBaseURL != "" {
		sess.BaseURL = opts.accessBaseURL
		sess.AllowInsecureHTTP = opts.allowInsecureHTTP
	}
	loginURL, err := access.WarpLoginURL(org)
	if err != nil {
		return "", access.TokenClaims{}, err
	}
	fmt.Fprintf(stderr, "[1/3] Opening %s ...\n", loginURL)
	if _, err := sess.Start(ctx); err != nil {
		return "", access.TokenClaims{}, err
	}
	fmt.Fprintf(stderr, "[2/3] Requesting One-time PIN email for %s ...\n", sanitizeLogField(email))
	if err := sess.SubmitEmail(ctx, email); err != nil {
		return "", access.TokenClaims{}, err
	}
	code, err := promptRequired(ctx, reader, stderr, "[3/3] Enter verification code from email")
	if err != nil {
		return "", access.TokenClaims{}, err
	}
	tok, claims, err := sess.SubmitCode(ctx, code)
	if err != nil {
		return "", access.TokenClaims{}, err
	}
	return tok, claims, nil
}

func buildTransport(proxyRaw string) (http.RoundTripper, error) {
	base := http.DefaultTransport.(*http.Transport).Clone()
	if strings.TrimSpace(proxyRaw) == "" {
		base.Proxy = http.ProxyFromEnvironment
		return base, nil
	}
	u, err := url.Parse(strings.TrimSpace(proxyRaw))
	if err != nil || u.Scheme == "" || u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("invalid --proxy URL: expected scheme://host[:port] (supported: http, https, socks5, socks5h)")
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, errors.New("invalid --proxy URL: unsupported scheme (supported: http, https, socks5, socks5h)")
	}
	base.Proxy = http.ProxyURL(u)
	return base, nil
}

// lineReader reads lines with context cancellation and clean EOF handling.
// Goroutine-reclaimed cancellation is guaranteed for:
//   - *os.File on Darwin/Linux (fd < 1024) via select(2) (no background goroutine),
//   - readers implementing SetReadDeadline (deadline loop, no background goroutine),
//   - *os.File on Windows when CancelIoEx succeeds (actively unblocks and reaps the reader goroutine),
//   - owned io.Closer inputs constructed with closeOnCancel=true (closed and reaped on cancel).
//
// For a borrowed, non-interruptible io.Reader (or if platform cancellation fails), cancellation
// returns ctx.Err() immediately (allowing one-shot CLI exit) without closing the caller's reader.
type lineReader struct {
	file          *os.File
	raw           io.Reader
	br            *bufio.Reader
	buf           []byte
	useFallback   bool
	closeOnCancel bool
}

type readDeadliner interface {
	SetReadDeadline(time.Time) error
}

func newLineReader(r io.Reader) *lineReader {
	if f, ok := r.(*os.File); ok {
		return &lineReader{file: f, raw: r}
	}
	return &lineReader{raw: r, br: bufio.NewReader(r)}
}

func (lr *lineReader) readLine(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if lr.useFallback {
		return lr.readLineFallback(ctx)
	}
	if lr.file != nil {
		return lr.readLineFile(ctx)
	}
	if dl, ok := lr.raw.(readDeadliner); ok {
		if line, handled, err := lr.readLineDeadline(ctx, dl); handled {
			return line, err
		}
	}
	lr.useFallback = true
	return lr.readLineFallback(ctx)
}

func (lr *lineReader) readLineFile(ctx context.Context) (string, error) {
	for {
		if idx := bytes.IndexByte(lr.buf, '\n'); idx >= 0 {
			line := string(lr.buf[:idx+1])
			lr.buf = lr.buf[idx+1:]
			return line, nil
		}
		ready, err := waitFileReadableFn(ctx, lr.file)
		if errors.Is(err, errWaitUnsupported) {
			if line, handled, dlErr := lr.readLineDeadline(ctx, lr.file); handled {
				return line, dlErr
			}
			// Initialize the buffered fallback reader exactly once while keeping lr.file intact
			// for platform cancellation (e.g. Windows CancelIoEx), so pre-buffered lines are never lost.
			if lr.br == nil {
				if len(lr.buf) > 0 {
					lr.br = bufio.NewReader(io.MultiReader(bytes.NewReader(lr.buf), lr.file))
					lr.buf = nil
				} else {
					lr.br = bufio.NewReader(lr.file)
				}
			}
			lr.useFallback = true
			return lr.readLineFallback(ctx)
		}
		if err != nil {
			return "", err
		}
		if !ready {
			continue
		}
		var tmp [256]byte
		n, readErr := lr.file.Read(tmp[:])
		if n > 0 {
			lr.buf = append(lr.buf, tmp[:n]...)
			if idx := bytes.IndexByte(lr.buf, '\n'); idx >= 0 {
				line := string(lr.buf[:idx+1])
				lr.buf = lr.buf[idx+1:]
				return line, nil
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				if len(lr.buf) > 0 {
					line := string(lr.buf)
					lr.buf = nil
					return line, nil
				}
				return "", io.EOF
			}
			return "", readErr
		}
	}
}

func (lr *lineReader) readLineDeadline(ctx context.Context, dl readDeadliner) (string, bool, error) {
	if err := dl.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		return "", false, nil
	}
	defer func() { _ = dl.SetReadDeadline(time.Time{}) }()
	for {
		if idx := bytes.IndexByte(lr.buf, '\n'); idx >= 0 {
			line := string(lr.buf[:idx+1])
			lr.buf = lr.buf[idx+1:]
			return line, true, nil
		}
		if err := ctx.Err(); err != nil {
			return "", true, err
		}
		_ = dl.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		var tmp [256]byte
		n, readErr := lr.raw.Read(tmp[:])
		if n > 0 {
			lr.buf = append(lr.buf, tmp[:n]...)
			if idx := bytes.IndexByte(lr.buf, '\n'); idx >= 0 {
				line := string(lr.buf[:idx+1])
				lr.buf = lr.buf[idx+1:]
				return line, true, nil
			}
		}
		if readErr != nil {
			if os.IsTimeout(readErr) {
				continue
			}
			if errors.Is(readErr, io.EOF) {
				if len(lr.buf) > 0 {
					line := string(lr.buf)
					lr.buf = nil
					return line, true, nil
				}
				return "", true, io.EOF
			}
			return "", true, readErr
		}
	}
}

func (lr *lineReader) readLineFallback(ctx context.Context) (string, error) {
	if lr.br == nil {
		lr.br = bufio.NewReader(lr.raw)
	}
	type result struct {
		line string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		line, err := lr.br.ReadString('\n')
		ch <- result{line: line, err: err}
	}()
	select {
	case <-ctx.Done():
		// Actively unblock the reader goroutine when platform cancellation or owned Closer is available.
		unblocked := false
		if lr.file != nil && cancelPendingFileRead(lr.file) {
			unblocked = true
		} else if lr.closeOnCancel {
			if c, ok := lr.raw.(io.Closer); ok {
				_ = c.Close()
				unblocked = true
			}
		}
		if unblocked {
			<-ch
		}
		return "", ctx.Err()
	case res := <-ch:
		if res.err != nil {
			if errors.Is(res.err, io.EOF) && len(res.line) > 0 {
				return res.line, nil
			}
			return "", res.err
		}
		return res.line, nil
	}
}

func promptDefault(ctx context.Context, reader *lineReader, stderr io.Writer, label, def string) (string, error) {
	if def != "" {
		fmt.Fprintf(stderr, "%s [%s]: ", label, def)
	} else {
		fmt.Fprintf(stderr, "%s: ", label)
	}
	line, err := reader.readLine(ctx)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return "", fmt.Errorf("input aborted (EOF) while reading %s", label)
		}
		return "", err
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return def, nil
	}
	return line, nil
}

func promptRequired(ctx context.Context, reader *lineReader, stderr io.Writer, label string) (string, error) {
	for {
		fmt.Fprintf(stderr, "%s: ", label)
		line, err := reader.readLine(ctx)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return "", fmt.Errorf("input aborted (EOF) while reading %s", label)
			}
			return "", err
		}
		line = strings.TrimSpace(line)
		if line != "" {
			return line, nil
		}
	}
}

func sanitizeLogField(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			fmt.Fprintf(&b, "\\x%02x", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}

func formatOptionalV6(v6 string) string {
	if v6 == "" {
		return ""
	}
	return ", " + v6
}
