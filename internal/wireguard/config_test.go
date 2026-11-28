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

const testPrivKey = "CAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJmY=" // non-zero clamped 32-byte key base64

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
					Host:  "engage.cloudflareclient.com:2408",
					V4:    "162.159.193.1:0",
					V6:    "[2606:4700:100::a29f:c101]:0",
					Ports: []int{2408, 500, 1701, 4500},
				},
			}},
		},
	}
}

func TestExtractAndRenderDualStackDefaults(t *testing.T) {
	cfg, err := Extract(sampleResp(), testPrivKey)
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
		"Endpoint = 162.159.193.1:2408\n# Endpoint = [2606:4700:100::a29f:c101]:2408\n",
		"PersistentKeepalive = 25",
		"\nReserved = 1,2,3\n",
	}
	for _, w := range wants {
		if !strings.Contains(out, w) {
			t.Errorf("rendered config missing %q\n--- got ---\n%s", w, out)
		}
	}
}

func TestExtractWithoutIPv6Address(t *testing.T) {
	r := sampleResp()
	r.Config.Interface.Addresses.V6 = ""
	cfg, err := Extract(r, testPrivKey)
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}

	out := cfg.Render()
	wants := []string{
		"Address = 172.16.0.2/32\n",
		"DNS = 162.159.36.1\n",
		"AllowedIPs = 0.0.0.0/0\n",
		"\nReserved = 1,2,3\n",
	}
	for _, w := range wants {
		if !strings.Contains(out, w) {
			t.Errorf("rendered config missing %q\n--- got ---\n%s", w, out)
		}
	}
}

func TestPickEndpointPriority(t *testing.T) {
	t.Run("prefers API endpoint.v4 over engage.cloudflareclient.com host", func(t *testing.T) {
		r := sampleResp()
		r.Config.Peers[0].Endpoint = warp.EndpointInfo{
			V4:    "162.159.193.4:0",
			Host:  "engage.cloudflareclient.com:2408",
			Ports: []int{2408, 500, 1701, 4500},
		}
		cfg, err := Extract(r, testPrivKey)
		if err != nil {
			t.Fatalf("Extract: %v", err)
		}
		if cfg.Endpoint != "162.159.193.4:2408" {
			t.Fatalf("Endpoint = %q, want 162.159.193.4:2408", cfg.Endpoint)
		}
	})

	t.Run("falls back to host port when ports list is empty", func(t *testing.T) {
		r := sampleResp()
		r.Config.Peers[0].Endpoint = warp.EndpointInfo{
			V4:   "162.159.193.5:0",
			Host: "engage.cloudflareclient.com:4500",
		}
		cfg, err := Extract(r, testPrivKey)
		if err != nil {
			t.Fatalf("Extract: %v", err)
		}
		if cfg.Endpoint != "162.159.193.5:4500" {
			t.Fatalf("Endpoint = %q, want 162.159.193.5:4500", cfg.Endpoint)
		}
	})

	t.Run("preserves explicit non-zero port in endpoint.v4", func(t *testing.T) {
		r := sampleResp()
		r.Config.Peers[0].Endpoint = warp.EndpointInfo{
			V4:    "162.159.193.6:500",
			Host:  "engage.cloudflareclient.com:2408",
			Ports: []int{2408},
		}
		cfg, err := Extract(r, testPrivKey)
		if err != nil {
			t.Fatalf("Extract: %v", err)
		}
		if cfg.Endpoint != "162.159.193.6:500" {
			t.Fatalf("Endpoint = %q, want 162.159.193.6:500", cfg.Endpoint)
		}
	})

	t.Run("uses endpoint.v6 when v4 is empty without duplicate comment", func(t *testing.T) {
		r := sampleResp()
		r.Config.Peers[0].Endpoint = warp.EndpointInfo{
			V6:    "[2606:4700:100::a29f:c101]:0",
			Host:  "engage.cloudflareclient.com:2408",
			Ports: []int{2408},
		}
		cfg, err := Extract(r, testPrivKey)
		if err != nil {
			t.Fatalf("Extract: %v", err)
		}
		if cfg.Endpoint != "[2606:4700:100::a29f:c101]:2408" {
			t.Fatalf("Endpoint = %q, want [2606:4700:100::a29f:c101]:2408", cfg.Endpoint)
		}
		if cfg.EndpointV6 != "" || strings.Contains(cfg.Render(), "# Endpoint =") {
			t.Fatalf("expected no duplicate commented IPv6 endpoint when Endpoint is already IPv6, got:\n%s", cfg.Render())
		}
	})

	t.Run("normalizes IPv4-mapped IPv6 endpoint", func(t *testing.T) {
		r := sampleResp()
		r.Config.Peers[0].Endpoint = warp.EndpointInfo{
			V6:    "[::ffff:162.159.193.1]:2408",
			Ports: []int{2408},
		}
		cfg, err := Extract(r, testPrivKey)
		if err != nil {
			t.Fatalf("Extract: %v", err)
		}
		if cfg.Endpoint != "162.159.193.1:2408" {
			t.Fatalf("Endpoint = %q, want 162.159.193.1:2408", cfg.Endpoint)
		}
	})

	t.Run("replaces engage.cloudflareclient.com host-only fallback with Zero Trust default ingress while preserving port", func(t *testing.T) {
		cases := []struct {
			name string
			ep   warp.EndpointInfo
			want string
		}{
			{
				name: "default port",
				ep:   warp.EndpointInfo{Host: "engage.cloudflareclient.com:2408"},
				want: "162.159.193.1:2408",
			},
			{
				name: "non-default port with trailing dot and uppercase",
				ep:   warp.EndpointInfo{Host: "ENGAGE.CLOUDFLARECLIENT.COM.:4500"},
				want: "162.159.193.1:4500",
			},
			{
				name: "bare host uses ports list",
				ep:   warp.EndpointInfo{Host: "engage.cloudflareclient.com", Ports: []int{500, 2408}},
				want: "162.159.193.1:500",
			},
			{
				name: "zero port falls back to ports list",
				ep:   warp.EndpointInfo{Host: "engage.cloudflareclient.com:0", Ports: []int{1701}},
				want: "162.159.193.1:1701",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				r := sampleResp()
				r.Config.Peers[0].Endpoint = tc.ep
				cfg, err := Extract(r, testPrivKey)
				if err != nil {
					t.Fatalf("Extract: %v", err)
				}
				if cfg.Endpoint != tc.want {
					t.Fatalf("Endpoint = %q, want %q", cfg.Endpoint, tc.want)
				}
			})
		}
	})

	t.Run("preserves custom non-engage hostname when v4 and v6 are empty", func(t *testing.T) {
		r := sampleResp()
		r.Config.Peers[0].Endpoint = warp.EndpointInfo{
			Host: "zt-custom.example.com:4500",
		}
		cfg, err := Extract(r, testPrivKey)
		if err != nil {
			t.Fatalf("Extract: %v", err)
		}
		if cfg.Endpoint != "zt-custom.example.com:4500" {
			t.Fatalf("Endpoint = %q, want zt-custom.example.com:4500", cfg.Endpoint)
		}
	})

	t.Run("defaults to Zero Trust ingress when peer endpoint is empty", func(t *testing.T) {
		r := sampleResp()
		r.Config.Peers[0].Endpoint = warp.EndpointInfo{}
		cfg, err := Extract(r, testPrivKey)
		if err != nil {
			t.Fatalf("Extract: %v", err)
		}
		if cfg.Endpoint != "162.159.193.1:2408" {
			t.Fatalf("Endpoint = %q, want 162.159.193.1:2408", cfg.Endpoint)
		}
	})
}

func TestExtractRejectsConfigInjectionAndMalformedFields(t *testing.T) {
	t.Run("newline in device name", func(t *testing.T) {
		r := sampleResp()
		r.Name = "host\nPostUp = id"
		if _, err := Extract(r, testPrivKey); err == nil {
			t.Fatal("expected error for newline in device name")
		}
	})

	t.Run("newline in organization", func(t *testing.T) {
		r := sampleResp()
		r.Account.Organization = "acme\r\n[Peer]"
		if _, err := Extract(r, testPrivKey); err == nil {
			t.Fatal("expected error for CRLF in organization")
		}
	})

	t.Run("invalid IPv4 address from API", func(t *testing.T) {
		r := sampleResp()
		r.Config.Interface.Addresses.V4 = "172.16.0.2\nPostUp = evil"
		if _, err := Extract(r, testPrivKey); err == nil {
			t.Fatal("expected error for invalid IPv4 address")
		}
	})

	t.Run("IPv6 interface address with zone newline injection", func(t *testing.T) {
		r := sampleResp()
		r.Config.Interface.Addresses.V6 = "fe80::1%eth0\nPostUp = id"
		if _, err := Extract(r, testPrivKey); err == nil {
			t.Fatal("expected error for IPv6 address with newline in zone")
		}
	})

	t.Run("IPv6 interface address with plain zone identifier", func(t *testing.T) {
		r := sampleResp()
		r.Config.Interface.Addresses.V6 = "fe80::1%eth0"
		if _, err := Extract(r, testPrivKey); err == nil {
			t.Fatal("expected error for IPv6 interface address with zone identifier")
		}
	})

	t.Run("API endpoint with IPv6 zone identifier", func(t *testing.T) {
		r := sampleResp()
		r.Config.Peers[0].Endpoint = warp.EndpointInfo{V6: "[fe80::1%eth0]:2408"}
		if _, err := Extract(r, testPrivKey); err == nil {
			t.Fatal("expected error for endpoint IPv6 zone identifier")
		}
	})

	t.Run("API secondary IPv6 endpoint with injection or zone identifier is rejected", func(t *testing.T) {
		r1 := sampleResp()
		r1.Config.Peers[0].Endpoint.V6 = "[2606:4700:100::1]:2408\nPostUp = evil"
		if _, err := Extract(r1, testPrivKey); err == nil {
			t.Fatal("expected error for newline injection in secondary IPv6 endpoint")
		}
		r2 := sampleResp()
		r2.Config.Peers[0].Endpoint.V6 = "[fe80::1%eth0]:2408"
		if _, err := Extract(r2, testPrivKey); err == nil {
			t.Fatal("expected error for IPv6 zone identifier in secondary IPv6 endpoint")
		}
	})

	t.Run("all-zero private key or peer public key is rejected", func(t *testing.T) {
		const zeroKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
		if _, err := Extract(sampleResp(), zeroKey); err == nil {
			t.Fatal("expected error for all-zero private key")
		}
		r := sampleResp()
		r.Config.Peers[0].PublicKey = zeroKey
		if _, err := Extract(r, testPrivKey); err == nil {
			t.Fatal("expected error for all-zero peer public key")
		}
	})

	t.Run("invalid peer public key from API", func(t *testing.T) {
		r := sampleResp()
		r.Config.Peers[0].PublicKey = "not-a-32-byte-key"
		if _, err := Extract(r, testPrivKey); err == nil {
			t.Fatal("expected error for invalid peer public key")
		}
	})

	t.Run("invalid endpoint from API", func(t *testing.T) {
		r := sampleResp()
		r.Config.Peers[0].Endpoint = warp.EndpointInfo{Host: "bad host:2408"}
		if _, err := Extract(r, testPrivKey); err == nil {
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
			if _, err := Extract(r, testPrivKey); err == nil {
				t.Fatalf("expected error for client_id %q (%s)", cid, name)
			}
		})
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
	// Length bound
	longHost := strings.Repeat("a", 300)
	gotLong := SafeFilename(longHost, "")
	if len(gotLong) > maxSafeFilenameBaseLen+len(".conf") {
		t.Errorf("SafeFilename did not bound length: len=%d (%q)", len(gotLong), gotLong)
	}
	// Windows reserved device names
	for _, reserved := range []string{"CON", "con", "PRN", "aux", "NUL", "COM1", "com9", "LPT1", "lpt9", "CON.local"} {
		got := SafeFilename(reserved, "")
		if !strings.HasPrefix(got, "warp-") || !strings.HasSuffix(got, ".conf") {
			t.Errorf("SafeFilename(%q) = %q, expected warp- prefix to avoid Windows reserved name", reserved, got)
		}
	}
}

func TestExtractMixedFormatAddressesAndIncompleteFirstPeer(t *testing.T) {
	t.Run("mixed format addresses preserve legacy IPv6 when new format only has IPv4", func(t *testing.T) {
		r := sampleResp()
		r.Config.Interface.Addresses.V6 = ""
		r.Addresses = []warp.InterfaceAddress{{V6: "2606:4700:cf1:1000::9"}}
		cfg, err := Extract(r, testPrivKey)
		if err != nil {
			t.Fatalf("Extract: %v", err)
		}
		if cfg.AddressV4 != "172.16.0.2" || cfg.AddressV6 != "2606:4700:cf1:1000::9" {
			t.Fatalf("mixed addresses = (%q, %q), want (172.16.0.2, 2606:4700:cf1:1000::9)", cfg.AddressV4, cfg.AddressV6)
		}
		if cfg.DNS != DefaultDNSDual || cfg.AllowedIPs != DefaultAllowedAll {
			t.Fatalf("expected dual-stack DNS and AllowedIPs, got DNS=%q AllowedIPs=%q", cfg.DNS, cfg.AllowedIPs)
		}
	})

	t.Run("skips incomplete first peer in favor of complete second peer", func(t *testing.T) {
		const secondPub = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
		r := sampleResp()
		r.Config.Peers = []warp.PeerInfo{
			{
				PublicKey: "", // incomplete: missing public key
				Endpoint:  warp.EndpointInfo{V4: "162.159.193.99:2408"},
			},
			{
				PublicKey: secondPub,
				Endpoint:  warp.EndpointInfo{V4: "162.159.193.7:0", Ports: []int{500}},
			},
		}
		cfg, err := Extract(r, testPrivKey)
		if err != nil {
			t.Fatalf("Extract: %v", err)
		}
		if cfg.PeerPublicKey != secondPub || cfg.Endpoint != "162.159.193.7:500" {
			t.Fatalf("got peer (%q, %q), want (%q, 162.159.193.7:500)", cfg.PeerPublicKey, cfg.Endpoint, secondPub)
		}
	})

	t.Run("skips peer with non-empty invalid public key or invalid endpoint in favor of valid second peer", func(t *testing.T) {
		const secondPub = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="
		r := sampleResp()
		r.Config.Peers = []warp.PeerInfo{
			{
				PublicKey: "not-valid-base64-pubkey!!!",
				Endpoint:  warp.EndpointInfo{V4: "162.159.193.99:2408"},
			},
			{
				PublicKey: warp.DefaultPeerPublicKey,
				Endpoint:  warp.EndpointInfo{Host: "bad host:2408"},
			},
			{
				PublicKey: secondPub,
				Endpoint:  warp.EndpointInfo{V4: "162.159.193.8:0", V6: "[2606:4700:100::a29f:c108]:0", Ports: []int{4500}},
			},
		}
		cfg, err := Extract(r, testPrivKey)
		if err != nil {
			t.Fatalf("Extract: %v", err)
		}
		if cfg.PeerPublicKey != secondPub || cfg.Endpoint != "162.159.193.8:4500" || cfg.EndpointV6 != "[2606:4700:100::a29f:c108]:4500" {
			t.Fatalf("got peer (%q, %q, %q), want (%q, 162.159.193.8:4500, [2606:4700:100::a29f:c108]:4500)",
				cfg.PeerPublicKey, cfg.Endpoint, cfg.EndpointV6, secondPub)
		}
	})

	t.Run("does not pair default public key with partial peer custom endpoint", func(t *testing.T) {
		r := sampleResp()
		r.Config.Peers = []warp.PeerInfo{{
			PublicKey: "",
			Endpoint:  warp.EndpointInfo{Host: "custom.example.com:2408"},
		}}
		cfg, err := Extract(r, testPrivKey)
		if err != nil {
			t.Fatalf("Extract: %v", err)
		}
		if cfg.PeerPublicKey != warp.DefaultPeerPublicKey || cfg.Endpoint != warp.DefaultEndpoint {
			t.Fatalf("got (%q, %q), want cohesive default pair (%q, %q)", cfg.PeerPublicKey, cfg.Endpoint, warp.DefaultPeerPublicKey, warp.DefaultEndpoint)
		}
	})
}

func TestWriteFileNewLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fresh.conf")
	if err := WriteFile(path, "wg-config", false); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "fresh.conf" {
		t.Fatalf("expected only fresh.conf in dir, got %d entries", len(entries))
	}
}
