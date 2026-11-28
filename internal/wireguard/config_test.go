package wireguard

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/HappyLeslieAlexander/zerotrust-to-wireguard/internal/warp"
)

const testPrivKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" // 32 zero bytes base64

func sampleResp() *warp.RegistrationResponse {
	return &warp.RegistrationResponse{
		ID:      "device-uuid-123",
		Name:    "my-linux-box",
		Account: warp.AccountInfo{AccountType: "team", Organization: "acme"},
		Config: warp.TunnelConfig{
			ClientID: "AQID", // 3 bytes: [1, 2, 3]
			Interface: warp.InterfaceInfo{
				Addresses: warp.InterfaceAddress{
					V4: "172.16.0.2",
					V6: "2606:4700:110:8a00::2",
				},
			},
			Peers: []warp.PeerInfo{{
				PublicKey: warp.DefaultPeerPublicKey,
				Endpoint: warp.EndpointInfo{
					Host: "engage.cloudflareclient.com:2408",
					V4:   "162.159.192.1:0",
				},
			}},
		},
	}
}

func TestExtractAndRenderWithReservedDefault(t *testing.T) {
	cfg, err := Extract(sampleResp(), testPrivKey, RenderOptions{
		MTU:             DefaultMTU,
		Keepalive:       DefaultKeepalive,
		IncludeReserved: true,
	})
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}

	out := cfg.Render()
	wants := []string{
		"PrivateKey = " + testPrivKey,
		"Address = 172.16.0.2/32, 2606:4700:110:8a00::2/128",
		"DNS = 162.159.36.1, 2606:4700:4700::1111",
		"MTU = 1280",
		"PublicKey = " + warp.DefaultPeerPublicKey,
		"AllowedIPs = 0.0.0.0/0, ::/0",
		"Endpoint = engage.cloudflareclient.com:2408",
		"PersistentKeepalive = 25",
		"\nReserved = 1, 2, 3\n",
	}
	for _, w := range wants {
		if !strings.Contains(out, w) {
			t.Errorf("rendered config missing %q\n--- got ---\n%s", w, out)
		}
	}
}

func TestExtractAndRenderCustomOptionsAndNoReserved(t *testing.T) {
	cfg, err := Extract(sampleResp(), testPrivKey, RenderOptions{
		Endpoint:        "162.159.192.5:2408",
		DNS:             "none",
		MTU:             1420,
		AllowedIPs:      "10.0.0.0/8",
		Keepalive:       0,
		IPv4Only:        true,
		IncludeReserved: false,
	})
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}

	out := cfg.Render()
	if !strings.Contains(out, "Address = 172.16.0.2/32\n") {
		t.Errorf("expected IPv4-only Address, got:\n%s", out)
	}
	if strings.Contains(out, "\nDNS =") {
		t.Errorf("expected DNS line to be omitted, got:\n%s", out)
	}
	if strings.Contains(out, "PersistentKeepalive") {
		t.Errorf("expected PersistentKeepalive to be omitted, got:\n%s", out)
	}
	if !strings.Contains(out, "Endpoint = 162.159.192.5:2408\n") {
		t.Errorf("expected custom Endpoint, got:\n%s", out)
	}
	if !strings.Contains(out, "AllowedIPs = 10.0.0.0/8\n") {
		t.Errorf("expected custom AllowedIPs, got:\n%s", out)
	}
	if strings.Contains(out, "\nReserved =") || !strings.Contains(out, "\n# Reserved = 1, 2, 3\n") {
		t.Errorf("expected Reserved to be commented out when IncludeReserved=false, got:\n%s", out)
	}
}

func TestExtractRejectsConfigInjectionAndMalformedFields(t *testing.T) {
	t.Run("newline in device name", func(t *testing.T) {
		r := sampleResp()
		r.Name = "host\nPostUp = id"
		if _, err := Extract(r, testPrivKey, RenderOptions{IncludeReserved: true}); err == nil {
			t.Fatal("expected error for newline in device name")
		}
	})

	t.Run("newline in organization", func(t *testing.T) {
		r := sampleResp()
		r.Account.Organization = "acme\r\n[Peer]"
		if _, err := Extract(r, testPrivKey, RenderOptions{IncludeReserved: true}); err == nil {
			t.Fatal("expected error for CRLF in organization")
		}
	})

	t.Run("newline in DNS option", func(t *testing.T) {
		if _, err := Extract(sampleResp(), testPrivKey, RenderOptions{
			DNS:             "1.1.1.1\nPostUp = id",
			IncludeReserved: true,
		}); err == nil {
			t.Fatal("expected error for newline in DNS")
		}
	})

	t.Run("invalid IPv4 address from API", func(t *testing.T) {
		r := sampleResp()
		r.Config.Interface.Addresses.V4 = "172.16.0.2\nPostUp = evil"
		if _, err := Extract(r, testPrivKey, RenderOptions{IncludeReserved: true}); err == nil {
			t.Fatal("expected error for invalid IPv4 address")
		}
	})

	t.Run("IPv6 interface address with zone newline injection", func(t *testing.T) {
		r := sampleResp()
		r.Config.Interface.Addresses.V6 = "fe80::1%eth0\nPostUp = id"
		if _, err := Extract(r, testPrivKey, RenderOptions{IncludeReserved: true}); err == nil {
			t.Fatal("expected error for IPv6 address with newline in zone")
		}
	})

	t.Run("IPv6 interface address with plain zone identifier", func(t *testing.T) {
		r := sampleResp()
		r.Config.Interface.Addresses.V6 = "fe80::1%eth0"
		if _, err := Extract(r, testPrivKey, RenderOptions{IncludeReserved: true}); err == nil {
			t.Fatal("expected error for IPv6 interface address with zone identifier")
		}
	})

	t.Run("DNS and Endpoint reject IPv6 zone identifier", func(t *testing.T) {
		if err := ValidateRenderOptions(RenderOptions{DNS: "fe80::1%eth0"}); err == nil {
			t.Fatal("expected error for DNS IPv6 zone identifier")
		}
		if err := ValidateRenderOptions(RenderOptions{Endpoint: "[fe80::1%eth0]:2408"}); err == nil {
			t.Fatal("expected error for Endpoint IPv6 zone identifier")
		}
	})

	t.Run("invalid peer public key from API", func(t *testing.T) {
		r := sampleResp()
		r.Config.Peers[0].PublicKey = "not-a-32-byte-key"
		if _, err := Extract(r, testPrivKey, RenderOptions{IncludeReserved: true}); err == nil {
			t.Fatal("expected error for invalid peer public key")
		}
	})

	t.Run("invalid endpoint", func(t *testing.T) {
		if _, err := Extract(sampleResp(), testPrivKey, RenderOptions{
			Endpoint:        "bad host:2408",
			IncludeReserved: true,
		}); err == nil {
			t.Fatal("expected error for invalid endpoint")
		}
	})
}

func TestExtractRejectsMissingOrWrongLengthReserved(t *testing.T) {
	for name, cid := range map[string]string{
		"missing": "",
		"2 bytes": "AQI=",
		"4 bytes": "AQIDBA==",
		"bad b64": "!!!",
	} {
		t.Run(name, func(t *testing.T) {
			r := sampleResp()
			r.Config.ClientID = cid
			if _, err := Extract(r, testPrivKey, RenderOptions{IncludeReserved: true}); err == nil {
				t.Fatalf("expected error for client_id %q (%s)", cid, name)
			}
		})
	}
}

func TestIPv4OnlyRejectsExplicitIPv6Options(t *testing.T) {
	if err := ValidateRenderOptions(RenderOptions{
		IPv4Only: true,
		DNS:      "162.159.36.1, 2606:4700:4700::1111",
	}); err == nil {
		t.Fatal("expected --ipv4-only with IPv6 DNS to fail")
	}
	if err := ValidateRenderOptions(RenderOptions{
		IPv4Only:   true,
		AllowedIPs: "0.0.0.0/0, ::/0",
	}); err == nil {
		t.Fatal("expected --ipv4-only with IPv6 AllowedIPs to fail")
	}
	if err := ValidateRenderOptions(RenderOptions{
		IPv4Only: true,
		Endpoint: "[2606:4700::1]:2408",
	}); err == nil {
		t.Fatal("expected --ipv4-only with IPv6 Endpoint to fail")
	}
	if err := ValidateRenderOptions(RenderOptions{
		IPv4Only:   true,
		DNS:        "1.1.1.1",
		AllowedIPs: "10.0.0.0/8",
		Endpoint:   "162.159.192.1:2408",
	}); err != nil {
		t.Fatalf("valid IPv4-only options failed: %v", err)
	}

	// IPv4-mapped IPv6 addresses and >=/96 prefixes must normalize to plain IPv4 under --ipv4-only.
	cfg, err := Extract(sampleResp(), testPrivKey, RenderOptions{
		IPv4Only:        true,
		DNS:             "::ffff:1.1.1.1",
		AllowedIPs:      "::ffff:10.0.0.0/104",
		Endpoint:        "[::ffff:162.159.192.1]:2408",
		IncludeReserved: true,
	})
	if err != nil {
		t.Fatalf("expected unmappable-to-v4 IPv4-mapped options to normalize cleanly: %v", err)
	}
	if cfg.DNS != "1.1.1.1" {
		t.Errorf("normalized DNS = %q, want 1.1.1.1", cfg.DNS)
	}
	if cfg.AllowedIPs != "10.0.0.0/8" {
		t.Errorf("normalized AllowedIPs = %q, want 10.0.0.0/8", cfg.AllowedIPs)
	}
	if cfg.Endpoint != "162.159.192.1:2408" {
		t.Errorf("normalized Endpoint = %q, want 162.159.192.1:2408", cfg.Endpoint)
	}

	// Non-equivalent IPv4-mapped IPv6 prefix (< /96) must be rejected under --ipv4-only.
	if err := ValidateRenderOptions(RenderOptions{
		IPv4Only:   true,
		AllowedIPs: "::ffff:0:0/64",
	}); err == nil {
		t.Fatal("expected non-equivalent ::ffff:0:0/64 prefix to be rejected under --ipv4-only")
	}
}

func TestWriteFileOverwriteTightensPermissionsTo0600(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "existing.conf")

	// Pre-create a world-readable 0644 file.
	if err := os.WriteFile(path, []byte("old-content"), 0o644); err != nil {
		t.Fatalf("seed 0644 file: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("chmod 0644: %v", err)
	}

	// Non-overwrite must fail and leave existing file untouched.
	if err := WriteFile(path, "new-secret", false); err == nil {
		t.Fatal("expected WriteFile(overwrite=false) to fail on existing file")
	}

	// Overwrite must atomically replace the file (tightening to 0600 on Unix).
	if err := WriteFile(path, "new-secret", true); err != nil {
		t.Fatalf("WriteFile(overwrite=true): %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("overwritten file mode = %04o, want 0600", perm)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(raw) != "new-secret" {
		t.Fatalf("file content = %q, want new-secret", string(raw))
	}
}

func TestPermissionNoteMatchesPlatform(t *testing.T) {
	note := PermissionNote()
	if runtime.GOOS == "windows" {
		if strings.Contains(note, "(mode 0600)") || !strings.Contains(note, "NTFS ACL") {
			t.Fatalf("unexpected Windows PermissionNote: %q", note)
		}
	} else {
		if note != "(mode 0600)" {
			t.Fatalf("Unix PermissionNote = %q, want (mode 0600)", note)
		}
	}
}

func TestWriteFileConcurrentExclusiveOnlyOneSucceeds(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "race.conf")

	start := make(chan struct{})
	var succeeded atomic.Int32
	var failed atomic.Int32
	var wg sync.WaitGroup

	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if err := WriteFile(path, "secret-key", false); err == nil {
				succeeded.Add(1)
			} else {
				failed.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if succeeded.Load() != 1 || failed.Load() != 7 {
		t.Fatalf("concurrent O_EXCL results: succeeded=%d failed=%d, want 1 and 7", succeeded.Load(), failed.Load())
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("created file mode = %04o, want 0600", perm)
		}
	}
}

func TestSafeFilename(t *testing.T) {
	if got := SafeFilename("../bad/host name!", "id1"); got != "bad-host-name.conf" {
		t.Errorf("SafeFilename = %q, want bad-host-name.conf", got)
	}
	if got := SafeFilename("", "abc-123"); got != "abc-123.conf" {
		t.Errorf("SafeFilename fallback = %q, want abc-123.conf", got)
	}
}
