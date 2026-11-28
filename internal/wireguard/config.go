package wireguard

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/HappyLeslieAlexander/zerotrust-to-wireguard/internal/warp"
)

const (
	DefaultDNSV4      = "162.159.36.1"
	DefaultDNSV6      = "2606:4700:4700::1111"
	DefaultDNSDual    = DefaultDNSV4 + ", " + DefaultDNSV6
	DefaultMTU        = 1280
	DefaultKeepalive  = 25
	DefaultAllowedAll = "0.0.0.0/0, ::/0"
	DefaultAllowedV4  = "0.0.0.0/0"
)

var domainLabelRe = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// RenderOptions controls how the WireGuard .conf file is generated.
type RenderOptions struct {
	Endpoint        string // Optional override, e.g. 162.159.192.1:2408
	DNS             string // Optional override; "none" omits DNS line
	MTU             int    // Default 1280
	AllowedIPs      string // Default "0.0.0.0/0, ::/0" (or "0.0.0.0/0" when IPv4Only)
	Keepalive       int    // Default 25; <= 0 omits PersistentKeepalive
	IPv4Only        bool
	IncludeReserved bool // Default true: writes "Reserved = a, b, c" under [Peer]
}

// Config represents the validated WireGuard parameters ready for rendering.
type Config struct {
	DeviceID        string
	DeviceName      string
	AccountType     string
	Organization    string
	PrivateKey      string
	AddressV4       string
	AddressV6       string
	PeerPublicKey   string
	Endpoint        string
	ClientIDBase64  string
	Reserved        []byte
	DNS             string
	MTU             int
	AllowedIPs      string
	Keepalive       int
	IPv4Only        bool
	IncludeReserved bool
}

// ValidateRenderOptions validates user-supplied WireGuard rendering options before
// performing network calls, preventing wasted device registrations on invalid CLI flags.
func ValidateRenderOptions(opts RenderOptions) error {
	if ep := strings.TrimSpace(opts.Endpoint); ep != "" {
		if _, err := parseAndValidateEndpoint(ep, opts.IPv4Only); err != nil {
			return fmt.Errorf("invalid --endpoint: %w", err)
		}
	}
	if _, err := parseAndValidateDNS(opts.DNS, opts.IPv4Only, false); err != nil {
		return fmt.Errorf("invalid --dns: %w", err)
	}
	if _, err := parseAndValidateAllowedIPs(opts.AllowedIPs, opts.IPv4Only, false); err != nil {
		return fmt.Errorf("invalid --allowed-ips: %w", err)
	}
	if opts.MTU < 0 || opts.MTU > 65535 {
		return fmt.Errorf("invalid --mtu %d: must be between 0 and 65535", opts.MTU)
	}
	if opts.Keepalive < 0 || opts.Keepalive > 65535 {
		return fmt.Errorf("invalid --keepalive %d: must be between 0 and 65535", opts.Keepalive)
	}
	return nil
}

// Extract validates and builds a WireGuard Config from a Cloudflare WARP registration response
// and local private key. All fields are strictly validated to prevent config-injection attacks.
func Extract(resp *warp.RegistrationResponse, privateKey string, opts RenderOptions) (*Config, error) {
	if resp == nil {
		return nil, errors.New("registration response is nil")
	}
	if err := ValidateRenderOptions(opts); err != nil {
		return nil, err
	}

	privKey, err := validateWireGuardKey("private key", privateKey)
	if err != nil {
		return nil, err
	}

	// Validate metadata strings written to header comments to prevent newline/control injection.
	if err := rejectControlChars("device ID", resp.ID); err != nil {
		return nil, err
	}
	if err := rejectControlChars("device name", resp.Name); err != nil {
		return nil, err
	}
	if err := rejectControlChars("account type", resp.Account.AccountType); err != nil {
		return nil, err
	}
	if err := rejectControlChars("organization", resp.Account.Organization); err != nil {
		return nil, err
	}

	rawV4, rawV6 := pickAddresses(resp)
	if err := rejectControlChars("IPv4 interface address", rawV4); err != nil {
		return nil, err
	}
	if err := rejectControlChars("IPv6 interface address", rawV6); err != nil {
		return nil, err
	}
	if rawV4 == "" {
		return nil, errors.New("Cloudflare API response did not include an IPv4 interface address")
	}
	v4Addr, err := netip.ParseAddr(rawV4)
	if err != nil || !v4Addr.Is4() || v4Addr.Zone() != "" {
		return nil, fmt.Errorf("invalid IPv4 interface address %q in API response", rawV4)
	}
	var v6Str string
	if rawV6 != "" {
		v6Addr, err := netip.ParseAddr(rawV6)
		if err != nil || !v6Addr.Is6() || v6Addr.Is4In6() || v6Addr.Zone() != "" {
			return nil, fmt.Errorf("invalid IPv6 interface address %q in API response", rawV6)
		}
		v6Str = v6Addr.String()
	}

	rawPeerPub, rawEndpoint := pickPeer(resp)
	peerPub, err := validateWireGuardKey("peer public key", rawPeerPub)
	if err != nil {
		return nil, err
	}

	if ep := strings.TrimSpace(opts.Endpoint); ep != "" {
		rawEndpoint = ep
	}
	endpoint, err := parseAndValidateEndpoint(rawEndpoint, opts.IPv4Only)
	if err != nil {
		return nil, fmt.Errorf("invalid endpoint %q: %w", rawEndpoint, err)
	}

	// Cloudflare Zero Trust requires a 3-byte client_id (Reserved). Reject missing or malformed values.
	cid := strings.TrimSpace(resp.Config.ClientID)
	if cid == "" {
		return nil, errors.New("Cloudflare API response is missing required config.client_id (Reserved)")
	}
	if err := rejectControlChars("config.client_id", cid); err != nil {
		return nil, err
	}
	reserved, err := base64.StdEncoding.DecodeString(cid)
	if err != nil {
		return nil, fmt.Errorf("decode config.client_id %q: %w", cid, err)
	}
	if len(reserved) != 3 {
		return nil, fmt.Errorf("invalid config.client_id %q: decoded to %d bytes, want 3 bytes", cid, len(reserved))
	}

	hasV6 := !opts.IPv4Only && v6Str != ""
	dns, err := parseAndValidateDNS(opts.DNS, opts.IPv4Only, hasV6)
	if err != nil {
		return nil, err
	}

	mtu := opts.MTU
	if mtu <= 0 {
		mtu = DefaultMTU
	}

	allowed, err := parseAndValidateAllowedIPs(opts.AllowedIPs, opts.IPv4Only, hasV6)
	if err != nil {
		return nil, err
	}

	return &Config{
		DeviceID:        strings.TrimSpace(resp.ID),
		DeviceName:      strings.TrimSpace(resp.Name),
		AccountType:     strings.TrimSpace(resp.Account.AccountType),
		Organization:    strings.TrimSpace(resp.Account.Organization),
		PrivateKey:      privKey,
		AddressV4:       v4Addr.String(),
		AddressV6:       v6Str,
		PeerPublicKey:   peerPub,
		Endpoint:        endpoint,
		ClientIDBase64:  cid,
		Reserved:        reserved,
		DNS:             dns,
		MTU:             mtu,
		AllowedIPs:      allowed,
		Keepalive:       opts.Keepalive,
		IPv4Only:        opts.IPv4Only,
		IncludeReserved: opts.IncludeReserved,
	}, nil
}

// ReservedCSV formats Reserved bytes as "a, b, c".
func (c *Config) ReservedCSV() string {
	parts := make([]string, len(c.Reserved))
	for i, b := range c.Reserved {
		parts[i] = strconv.Itoa(int(b))
	}
	return strings.Join(parts, ", ")
}

// Render formats the configuration as a WireGuard .conf INI document.
func (c *Config) Render() string {
	var b strings.Builder

	b.WriteString("# Generated by zerotrust-to-wireguard\n")
	if c.DeviceName != "" {
		fmt.Fprintf(&b, "# Device Name: %s\n", c.DeviceName)
	}
	if c.DeviceID != "" {
		fmt.Fprintf(&b, "# Device ID: %s\n", c.DeviceID)
	}
	if c.Organization != "" || c.AccountType != "" {
		fmt.Fprintf(&b, "# Account: %s (%s)\n", c.Organization, c.AccountType)
	}
	if len(c.Reserved) > 0 {
		fmt.Fprintf(&b, "# Client ID: %s (Reserved: %s)\n", c.ClientIDBase64, c.ReservedCSV())
	}
	b.WriteString("\n[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", c.PrivateKey)

	addr := c.AddressV4 + "/32"
	if !c.IPv4Only && c.AddressV6 != "" {
		addr += ", " + c.AddressV6 + "/128"
	}
	fmt.Fprintf(&b, "Address = %s\n", addr)

	if c.DNS != "" {
		fmt.Fprintf(&b, "DNS = %s\n", c.DNS)
	}
	if c.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", c.MTU)
	}

	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", c.PeerPublicKey)
	fmt.Fprintf(&b, "AllowedIPs = %s\n", c.AllowedIPs)
	fmt.Fprintf(&b, "Endpoint = %s\n", c.Endpoint)
	if c.Keepalive > 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", c.Keepalive)
	}
	if len(c.Reserved) > 0 {
		if c.IncludeReserved {
			fmt.Fprintf(&b, "Reserved = %s\n", c.ReservedCSV())
		} else {
			fmt.Fprintf(&b, "# Reserved = %s\n", c.ReservedCSV())
		}
	}

	return b.String()
}

// WriteFile writes the rendered WireGuard config with guaranteed 0600 permissions.
//   - When overwrite is false, uses O_CREATE|O_EXCL atomically to avoid TOCTOU races.
//   - When overwrite is true, writes a fresh 0600 temporary file in the same directory
//     and atomically replaces the destination via os.Rename so pre-existing loose modes
//     (e.g. 0644) can never persist.
func WriteFile(path, content string, overwrite bool) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create output directory %q: %w", dir, err)
		}
	}

	if !overwrite {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("output file %q already exists (use --force to overwrite)", path)
			}
			return fmt.Errorf("create config file %q: %w", path, err)
		}
		if err := writeAndFinalize(f, content); err != nil {
			_ = os.Remove(path)
			return fmt.Errorf("write config file %q: %w", path, err)
		}
		return nil
	}

	tmpDir := dir
	if tmpDir == "" {
		tmpDir = "."
	}
	tmp, err := os.CreateTemp(tmpDir, ".zerotrust-wg-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary config file in %q: %w", tmpDir, err)
	}
	tmpPath := tmp.Name()
	if err := writeAndFinalize(tmp, content); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write temporary config file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("replace config file %q: %w", path, err)
	}
	return nil
}

// PermissionNote describes the filesystem permission guarantee for the current OS.
func PermissionNote() string {
	if runtime.GOOS == "windows" {
		return "(Windows: POSIX 0600 is not enforced; restrict NTFS ACL to your user account)"
	}
	return "(mode 0600)"
}

func writeAndFinalize(f *os.File, content string) error {
	if runtime.GOOS != "windows" {
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			return err
		}
	}
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// SafeFilename converts a hostname/device ID into a safe .conf filename.
func SafeFilename(name, fallbackID string) string {
	base := strings.TrimSpace(name)
	if base == "" {
		base = strings.TrimSpace(fallbackID)
	}
	if base == "" {
		return "warp-zerotrust.conf"
	}
	var b strings.Builder
	for _, r := range base {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	clean := strings.Trim(b.String(), ".-")
	if clean == "" {
		clean = "warp-zerotrust"
	}
	return clean + ".conf"
}

func rejectControlChars(field, val string) error {
	for _, r := range val {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s contains invalid control character (0x%02x)", field, r)
		}
	}
	return nil
}

func validateWireGuardKey(field, raw string) (string, error) {
	if err := rejectControlChars(field, raw); err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	if strings.ContainsAny(trimmed, " \t") {
		return "", fmt.Errorf("%s must not contain whitespace", field)
	}
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid base64 in %s: %w", field, err)
	}
	if len(decoded) != 32 {
		return "", fmt.Errorf("invalid %s length: got %d bytes, want 32", field, len(decoded))
	}
	return trimmed, nil
}

func isValidHostname(host string) bool {
	h := strings.TrimSuffix(host, ".")
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if !domainLabelRe.MatchString(label) {
			return false
		}
	}
	return true
}

func parseAndValidateEndpoint(raw string, ipv4Only bool) (string, error) {
	if err := rejectControlChars("endpoint", raw); err != nil {
		return "", err
	}
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("expected host:port (%w)", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid port %q (must be 1-65535)", portStr)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return "", fmt.Errorf("endpoint %q must not contain an IPv6 zone identifier", raw)
		}
		if addr.Is4In6() {
			addr = addr.Unmap()
		}
		if ipv4Only && !addr.Is4() {
			return "", fmt.Errorf("IPv6 endpoint %q conflicts with --ipv4-only", raw)
		}
		return net.JoinHostPort(addr.String(), strconv.Itoa(port)), nil
	}
	if !isValidHostname(host) {
		return "", fmt.Errorf("invalid endpoint host %q", host)
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func parseAndValidateDNS(raw string, ipv4Only, hasV6 bool) (string, error) {
	if err := rejectControlChars("dns", raw); err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(raw)
	switch strings.ToLower(trimmed) {
	case "":
		if ipv4Only || !hasV6 {
			return DefaultDNSV4, nil
		}
		return DefaultDNSDual, nil
	case "none", "off", "false":
		return "", nil
	}

	items := strings.Split(trimmed, ",")
	normalized := make([]string, 0, len(items))
	for _, item := range items {
		tok := strings.TrimSpace(item)
		if tok == "" {
			return "", fmt.Errorf("empty entry in DNS list %q", raw)
		}
		if addr, err := netip.ParseAddr(tok); err == nil {
			if addr.Zone() != "" {
				return "", fmt.Errorf("DNS entry %q must not contain an IPv6 zone identifier", tok)
			}
			if addr.Is4In6() {
				addr = addr.Unmap()
			}
			if ipv4Only && !addr.Is4() {
				return "", fmt.Errorf("IPv6 DNS server %q conflicts with --ipv4-only", tok)
			}
			normalized = append(normalized, addr.String())
			continue
		}
		if isValidHostname(tok) {
			normalized = append(normalized, tok)
			continue
		}
		return "", fmt.Errorf("invalid DNS entry %q (expected IP address or domain name)", tok)
	}
	return strings.Join(normalized, ", "), nil
}

func parseAndValidateAllowedIPs(raw string, ipv4Only, hasV6 bool) (string, error) {
	if err := rejectControlChars("allowed-ips", raw); err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		if ipv4Only || !hasV6 {
			return DefaultAllowedV4, nil
		}
		return DefaultAllowedAll, nil
	}

	items := strings.Split(trimmed, ",")
	normalized := make([]string, 0, len(items))
	for _, item := range items {
		tok := strings.TrimSpace(item)
		if tok == "" {
			return "", fmt.Errorf("empty entry in AllowedIPs list %q", raw)
		}
		prefix, err := netip.ParsePrefix(tok)
		if err != nil {
			return "", fmt.Errorf("invalid CIDR %q in AllowedIPs: %w", tok, err)
		}
		if prefix.Addr().Is4In6() {
			if prefix.Bits() >= 96 {
				prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
			} else if ipv4Only {
				return "", fmt.Errorf("IPv4-mapped IPv6 CIDR %q cannot be represented as an equivalent IPv4 prefix", tok)
			}
		}
		if ipv4Only && !prefix.Addr().Is4() {
			return "", fmt.Errorf("IPv6 CIDR %q in AllowedIPs conflicts with --ipv4-only", tok)
		}
		normalized = append(normalized, prefix.String())
	}
	return strings.Join(normalized, ", "), nil
}

func pickAddresses(resp *warp.RegistrationResponse) (string, string) {
	v4 := strings.TrimSpace(resp.Config.Interface.Addresses.V4)
	v6 := strings.TrimSpace(resp.Config.Interface.Addresses.V6)
	if v4 == "" {
		for _, a := range resp.Addresses {
			if v4 == "" {
				v4 = strings.TrimSpace(a.V4)
			}
			if v6 == "" {
				v6 = strings.TrimSpace(a.V6)
			}
		}
	}
	return v4, v6
}

func pickPeer(resp *warp.RegistrationResponse) (string, string) {
	peers := resp.Config.Peers
	if len(peers) == 0 {
		peers = resp.Peers
	}
	for _, p := range peers {
		pub := strings.TrimSpace(p.PublicKey)
		if pub == "" {
			pub = warp.DefaultPeerPublicKey
		}
		ep := pickEndpoint(p.Endpoint)
		return pub, ep
	}
	return warp.DefaultPeerPublicKey, warp.DefaultEndpoint
}

func pickEndpoint(ep warp.EndpointInfo) string {
	host := strings.TrimSpace(ep.Host)
	if host != "" && !strings.HasSuffix(host, ":0") {
		if _, _, err := net.SplitHostPort(host); err == nil {
			return host
		}
		return net.JoinHostPort(host, "2408")
	}
	v4 := strings.TrimSpace(ep.V4)
	if v4 != "" {
		h, port, err := net.SplitHostPort(v4)
		if err == nil {
			if port == "0" || port == "" {
				port = pickPort(ep.Ports)
			}
			return net.JoinHostPort(h, port)
		}
		return net.JoinHostPort(v4, pickPort(ep.Ports))
	}
	return warp.DefaultEndpoint
}

func pickPort(ports []int) string {
	for _, p := range ports {
		if p > 0 {
			return strconv.Itoa(p)
		}
	}
	return "2408"
}
