package main

import (
	"bufio"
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

var version = "0.1.0"

type cliOptions struct {
	// Auth
	org   string
	email string
	token string

	// Client identity & device metadata
	userAgent       string
	cfClientVersion string
	deviceType      string
	hostname        string
	model           string
	osVersion       string
	serial          string
	locale          string

	// WireGuard rendering
	endpoint   string
	dns        string
	mtu        int
	allowedIPs string
	keepalive  int
	ipv4Only   bool
	noReserved bool
	privateKey string

	// Network & output
	apiBase      string
	proxyURL     string
	outPath      string
	force        bool
	listProfiles bool
	showVersion  bool

	userAgentSet      bool
	allowInsecureHTTP bool // test hook only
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

	// Read CF_WARP_TOKEN only after flag parsing so PrintDefaults never leaks secrets in --help.
	if strings.TrimSpace(opts.token) == "" {
		opts.token = os.Getenv("CF_WARP_TOKEN")
	}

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

	// WireGuard config
	fs.StringVar(&opts.endpoint, "endpoint", "", "Override WireGuard endpoint (e.g. 162.159.192.1:2408)")
	fs.StringVar(&opts.dns, "dns", "", `Override DNS servers (default: "162.159.36.1, 2606:4700:4700::1111"; use "none" to omit)`)
	fs.IntVar(&opts.mtu, "mtu", wireguard.DefaultMTU, "WireGuard interface MTU")
	fs.StringVar(&opts.allowedIPs, "allowed-ips", "", `AllowedIPs CIDR list (default: "0.0.0.0/0, ::/0", or "0.0.0.0/0" with --ipv4-only)`)
	fs.IntVar(&opts.keepalive, "keepalive", wireguard.DefaultKeepalive, "PersistentKeepalive interval in seconds (0 to omit)")
	fs.BoolVar(&opts.ipv4Only, "ipv4-only", false, "Only include IPv4 Address/AllowedIPs/DNS")
	fs.BoolVar(&opts.noReserved, "no-reserved", false, "Comment out Reserved field instead of writing it under [Peer]")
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
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "user-agent" {
			opts.userAgentSet = true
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
	renderOpts := wireguard.RenderOptions{
		Endpoint:        opts.endpoint,
		DNS:             opts.dns,
		MTU:             opts.mtu,
		AllowedIPs:      opts.allowedIPs,
		Keepalive:       opts.keepalive,
		IPv4Only:        opts.ipv4Only,
		IncludeReserved: !opts.noReserved,
	}
	if err := wireguard.ValidateRenderOptions(renderOpts); err != nil {
		return err
	}

	transport, err := buildTransport(opts.proxyURL)
	if err != nil {
		return err
	}

	// Pre-check private key format if user supplied one.
	var kp warp.KeyPair
	if strings.TrimSpace(opts.privateKey) != "" {
		kp, err = warp.KeyPairFromPrivateKey(opts.privateKey)
	} else {
		kp, err = warp.GenerateKeyPair()
	}
	if err != nil {
		return err
	}

	reader := bufio.NewReader(stdin)
	interactive := strings.TrimSpace(opts.token) == "" && (strings.TrimSpace(opts.org) == "" || strings.TrimSpace(opts.email) == "")

	// In interactive mode, let user pick platform/User-Agent if not explicitly passed via --user-agent.
	uaInput := opts.userAgent
	if interactive && !opts.userAgentSet {
		uaInput = promptDefault(reader, stderr, "Client platform / User-Agent (linux|macos|windows|android|ios or custom)", "linux")
	}
	prof := profile.Resolve(uaInput, opts.cfClientVersion, opts.deviceType)

	// Determine hostname: use --name, or ask interactively when running interactively.
	hostname := strings.TrimSpace(opts.hostname)
	if hostname == "" && interactive {
		defaultHost, _ := os.Hostname()
		hostname = promptDefault(reader, stderr, "Custom device hostname (shown in CF Zero Trust Devices)", defaultHost)
	}
	if hostname == "" {
		hostname, _ = os.Hostname()
	}
	for _, r := range hostname {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("invalid --name %q: must not contain control characters", hostname)
		}
	}

	// Pre-check known destination file before registering a remote device.
	if outPath := strings.TrimSpace(opts.outPath); outPath != "" && outPath != "-" && !opts.force {
		if _, statErr := os.Stat(outPath); statErr == nil {
			return fmt.Errorf("output file %q already exists (use --force to overwrite)", outPath)
		}
	} else if strings.TrimSpace(opts.outPath) == "" && hostname != "" && !opts.force {
		candidate := wireguard.SafeFilename(hostname, "")
		if _, statErr := os.Stat(candidate); statErr == nil {
			return fmt.Errorf("default output file %q already exists (use --out or --force to overwrite)", candidate)
		}
	}

	// Step 1: Obtain & locally check Zero Trust Team Enrollment Token.
	teamToken, claims, err := obtainTeamToken(ctx, reader, stderr, opts, transport)
	if err != nil {
		return err
	}
	fmt.Fprintf(stderr, "[ok] Team Token local format check passed (payload/expiry only, not yet verified by Cloudflare; email: %s, issuer: %s, expires: %s)\n",
		nonEmpty(claims.Email, "unknown"),
		nonEmpty(claims.Issuer, "unknown"),
		time.Unix(claims.Exp, 0).Local().Format("15:04:05"))

	// Step 2: Register Zero Trust WireGuard device.
	fmt.Fprintf(stderr, "[..] Registering WireGuard device (User-Agent: %s, CF-Client-Version: %s, Hostname: %s)...\n",
		prof.UserAgent, prof.CFClientVersion, nonEmpty(hostname, "(default)"))

	httpClient := &http.Client{
		Timeout:   30 * time.Second,
		Transport: transport,
	}
	apiClient := warp.NewClient(opts.apiBase, prof, httpClient)
	apiClient.AllowInsecureHTTP = opts.allowInsecureHTTP

	resp, err := apiClient.RegisterWireGuard(ctx, warp.RegisterOptions{
		TeamToken:    teamToken,
		PublicKey:    kp.PublicKey,
		DeviceName:   hostname,
		Model:        opts.model,
		OSVersion:    opts.osVersion,
		SerialNumber: opts.serial,
		Locale:       opts.locale,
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
	wgCfg, err := wireguard.Extract(resp, kp.PrivateKey, renderOpts)
	if err != nil {
		return rollback(err)
	}
	rendered := wgCfg.Render()

	if opts.outPath == "-" {
		ignoreSIGPIPE()
		if _, err := io.WriteString(stdout, rendered); err != nil {
			return rollback(fmt.Errorf("write config to stdout: %w", err))
		}
		return nil
	}

	outPath := strings.TrimSpace(opts.outPath)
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
  Endpoint:     %s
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
		formatOptionalV6(wgCfg.AddressV6, opts.ipv4Only),
		wgCfg.Endpoint,
		nonEmpty(wgCfg.ReservedCSV(), "(none)"),
		prof.UserAgent,
		prof.CFClientVersion,
	)
	return nil
}

func obtainTeamToken(ctx context.Context, reader *bufio.Reader, stderr io.Writer, opts cliOptions, transport http.RoundTripper) (string, access.TokenClaims, error) {
	// Direct --token / CF_WARP_TOKEN
	if strings.TrimSpace(opts.token) != "" {
		tok := access.CleanToken(opts.token)
		claims, err := access.ValidateEnrollmentJWT(tok, opts.org, time.Now())
		if err != nil {
			return "", access.TokenClaims{}, fmt.Errorf("invalid --token: %w", err)
		}
		return tok, claims, nil
	}

	// Direct OTP flags (--org and --email)
	if strings.TrimSpace(opts.org) != "" && strings.TrimSpace(opts.email) != "" {
		return runOTPLogin(ctx, reader, stderr, opts.org, opts.email, transport)
	}

	// Interactive mode: choose between OTP email login and browser SSO token paste.
	fmt.Fprintln(stderr, "Select authentication method:")
	fmt.Fprintln(stderr, "  1) Local email One-time PIN (OTP) login")
	fmt.Fprintln(stderr, "  2) Paste Team Token from browser login (supports Google/GitHub/Okta SSO)")
	choice := promptDefault(reader, stderr, "Choice [1/2]", "1")

	switch choice {
	case "1":
		org := strings.TrimSpace(opts.org)
		if org == "" {
			org = promptRequired(reader, stderr, "Zero Trust organization name (xxx from xxx.cloudflareaccess.com)")
		}
		email := strings.TrimSpace(opts.email)
		if email == "" {
			email = promptRequired(reader, stderr, "Login email")
		}
		return runOTPLogin(ctx, reader, stderr, org, email, transport)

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
		raw := promptRequired(reader, stderr, "Paste Team Token or callback URL")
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

func runOTPLogin(ctx context.Context, reader *bufio.Reader, stderr io.Writer, org, email string, transport http.RoundTripper) (string, access.TokenClaims, error) {
	sess, err := access.NewOTPSession(org, transport)
	if err != nil {
		return "", access.TokenClaims{}, err
	}
	loginURL, err := access.WarpLoginURL(org)
	if err != nil {
		return "", access.TokenClaims{}, err
	}
	fmt.Fprintf(stderr, "[1/3] Opening %s ...\n", loginURL)
	if _, err := sess.Start(ctx); err != nil {
		return "", access.TokenClaims{}, err
	}
	fmt.Fprintf(stderr, "[2/3] Requesting One-time PIN email for %s ...\n", email)
	if err := sess.SubmitEmail(ctx, email); err != nil {
		return "", access.TokenClaims{}, err
	}
	code := promptRequired(reader, stderr, "[3/3] Enter verification code from email")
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
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid --proxy URL %q (expected e.g. http://127.0.0.1:7890 or socks5://127.0.0.1:1080)", proxyRaw)
	}
	base.Proxy = http.ProxyURL(u)
	return base, nil
}

func promptDefault(reader *bufio.Reader, stderr io.Writer, label, def string) string {
	if def != "" {
		fmt.Fprintf(stderr, "%s [%s]: ", label, def)
	} else {
		fmt.Fprintf(stderr, "%s: ", label)
	}
	line, _ := reader.ReadString('\n')
	line = strings.TrimSpace(line)
	if line == "" {
		return def
	}
	return line
}

func promptRequired(reader *bufio.Reader, stderr io.Writer, label string) string {
	for {
		fmt.Fprintf(stderr, "%s: ", label)
		line, err := reader.ReadString('\n')
		line = strings.TrimSpace(line)
		if line != "" || err != nil {
			return line
		}
	}
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}

func formatOptionalV6(v6 string, ipv4Only bool) string {
	if ipv4Only || v6 == "" {
		return ""
	}
	return ", " + v6
}
