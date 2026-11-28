package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/HappyLeslieAlexander/zerotrust-to-wireguard/internal/warp"
)

func makeValidTeamToken(org string) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	raw, _ := json.Marshal(map[string]any{
		"type":  "app",
		"warp":  true,
		"email": "tester@example.com",
		"iss":   "https://" + org + ".cloudflareaccess.com",
		"exp":   time.Now().Add(60 * time.Second).Unix(),
	})
	pl := base64.RawURLEncoding.EncodeToString(raw)
	sig := base64.RawURLEncoding.EncodeToString([]byte("dummy-sig-bytes-1234567890"))
	return hdr + "." + pl + "." + sig
}

type failingWriter struct{ err error }

func (f failingWriter) Write([]byte) (int, error) { return 0, f.err }

func TestHelpDoesNotLeakEnvToken(t *testing.T) {
	secret := "SUPER_SECRET_CF_WARP_TOKEN_DO_NOT_LEAK"
	t.Setenv("CF_WARP_TOKEN", secret)

	var errBuf bytes.Buffer
	_, err := parseFlags([]string{"--help"}, &errBuf)
	if err == nil {
		t.Fatal("expected flag.ErrHelp")
	}
	if strings.Contains(errBuf.String(), secret) {
		t.Fatalf("help output leaked CF_WARP_TOKEN: %s", errBuf.String())
	}
}

func TestRunPreflightPreventsRegistrationWhenOutputExists(t *testing.T) {
	dir := t.TempDir()
	outFile := filepath.Join(dir, "exists.conf")
	if err := os.WriteFile(outFile, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}

	var apiHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	opts := cliOptions{
		token:             makeValidTeamToken("acme"),
		org:               "acme",
		userAgent:         "linux",
		hostname:          "node-01",
		apiBase:           srv.URL,
		outPath:           outFile,
		force:             false,
		allowInsecureHTTP: true,
	}

	var stdout, stderr bytes.Buffer
	err := run(context.Background(), opts, strings.NewReader(""), &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected existing file preflight error, got %v", err)
	}
	if apiHits.Load() != 0 {
		t.Fatalf("expected 0 API calls when output preflight fails, got %d", apiHits.Load())
	}
}

func TestRunRollbackOnExtractionStdoutAndFileErrors(t *testing.T) {
	t.Run("extract failure rolls back remote device", func(t *testing.T) {
		var deleted atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v0/reg":
				_ = json.NewEncoder(w).Encode(warp.RegistrationResponse{
					ID:         "dev-rollback-extract",
					Token:      "tok-1",
					Name:       "node-01",
					TunnelType: "wireguard",
					Account:    warp.AccountInfo{ID: "acct-1", AccountType: "team", Organization: "acme"},
					Policy:     warp.PolicyInfo{TunnelProtocol: "wireguard"},
					Config: warp.TunnelConfig{
						ClientID: "", // Missing client_id causes Extract to fail
						Interface: warp.InterfaceInfo{
							Addresses: warp.InterfaceAddress{V4: "172.16.0.2"},
						},
					},
				})
			case r.Method == http.MethodDelete && r.URL.Path == "/v0/reg/dev-rollback-extract":
				deleted.Store(true)
				w.WriteHeader(http.StatusNoContent)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		opts := cliOptions{
			token:             makeValidTeamToken("acme"),
			userAgent:         "linux",
			hostname:          "node-01",
			apiBase:           srv.URL,
			outPath:           "-",
			allowInsecureHTTP: true,
		}
		var stdout, stderr bytes.Buffer
		err := run(context.Background(), opts, strings.NewReader(""), &stdout, &stderr)
		if err == nil || !strings.Contains(err.Error(), "rolled back and deleted device dev-rollback-extract") {
			t.Fatalf("expected rollback error with device ID, got %v", err)
		}
		if !deleted.Load() {
			t.Fatal("expected DELETE rollback to be invoked")
		}
	})

	t.Run("stdout write failure rolls back remote device", func(t *testing.T) {
		var deleted atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v0/reg":
				_ = json.NewEncoder(w).Encode(warp.RegistrationResponse{
					ID:         "dev-rollback-stdout",
					Token:      "tok-2",
					Name:       "node-02",
					TunnelType: "wireguard",
					Account:    warp.AccountInfo{ID: "acct-1", AccountType: "team", Organization: "acme"},
					Policy:     warp.PolicyInfo{TunnelProtocol: "wireguard"},
					Config: warp.TunnelConfig{
						ClientID: "AQID",
						Interface: warp.InterfaceInfo{
							Addresses: warp.InterfaceAddress{V4: "172.16.0.2"},
						},
						Peers: []warp.PeerInfo{{
							PublicKey: warp.DefaultPeerPublicKey,
							Endpoint:  warp.EndpointInfo{Host: "engage.cloudflareclient.com:2408"},
						}},
					},
				})
			case r.Method == http.MethodDelete && r.URL.Path == "/v0/reg/dev-rollback-stdout":
				deleted.Store(true)
				w.WriteHeader(http.StatusNoContent)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		opts := cliOptions{
			token:             makeValidTeamToken("acme"),
			userAgent:         "linux",
			hostname:          "node-02",
			apiBase:           srv.URL,
			outPath:           "-",
			allowInsecureHTTP: true,
		}
		var stderr bytes.Buffer
		err := run(context.Background(), opts, strings.NewReader(""), failingWriter{err: errors.New("broken pipe")}, &stderr)
		if err == nil || !strings.Contains(err.Error(), "broken pipe") || !strings.Contains(err.Error(), "dev-rollback-stdout") {
			t.Fatalf("expected stdout write failure with rollback info, got %v", err)
		}
		if !deleted.Load() {
			t.Fatal("expected DELETE rollback on stdout write failure")
		}
	})

	t.Run("file write failure with failed rollback surfaces device ID for manual cleanup", func(t *testing.T) {
		dir := t.TempDir()
		// Target path does not exist during preflight; create a conflicting directory during POST
		// so WriteFile(overwrite=true) fails on os.Rename after registration succeeds.
		targetDir := filepath.Join(dir, "becomes-a-dir.conf")

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v0/reg":
				_ = os.Mkdir(targetDir, 0o700)
				_ = json.NewEncoder(w).Encode(warp.RegistrationResponse{
					ID:         "dev-manual-cleanup-777",
					Token:      "tok-3",
					Name:       "node-03",
					TunnelType: "wireguard",
					Account:    warp.AccountInfo{ID: "acct-1", AccountType: "team", Organization: "acme"},
					Policy:     warp.PolicyInfo{TunnelProtocol: "wireguard"},
					Config: warp.TunnelConfig{
						ClientID: "AQID",
						Interface: warp.InterfaceInfo{
							Addresses: warp.InterfaceAddress{V4: "172.16.0.2"},
						},
						Peers: []warp.PeerInfo{{
							PublicKey: warp.DefaultPeerPublicKey,
							Endpoint:  warp.EndpointInfo{Host: "engage.cloudflareclient.com:2408"},
						}},
					},
				})
			case r.Method == http.MethodDelete:
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("delete failed"))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		opts := cliOptions{
			token:             makeValidTeamToken("acme"),
			userAgent:         "linux",
			hostname:          "node-03",
			apiBase:           srv.URL,
			outPath:           targetDir,
			force:             true,
			allowInsecureHTTP: true,
		}
		var stdout, stderr bytes.Buffer
		err := run(context.Background(), opts, strings.NewReader(""), &stdout, &stderr)
		if err == nil {
			t.Fatal("expected error when writing to a directory target")
		}
		if !strings.Contains(err.Error(), "dev-manual-cleanup-777") || !strings.Contains(err.Error(), "manually") {
			t.Fatalf("expected manual cleanup guidance with device ID, got: %v", err)
		}
	})
}

func TestRunEndToEndWrites0600ConfigAndAccurateTokenStatus(t *testing.T) {
	dir := t.TempDir()
	outFile := filepath.Join(dir, "ok.conf")
	// Pre-seed as 0644 to verify CLI --force tightens it to 0600.
	if err := os.WriteFile(outFile, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outFile, 0o644); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(warp.RegistrationResponse{
			ID:         "dev-ok-1",
			Token:      "tok-ok-1",
			Name:       "my-box",
			TunnelType: "wireguard",
			Account:    warp.AccountInfo{ID: "acct-1", AccountType: "team", Organization: "acme"},
			Policy:     PolicyInfoForTest("wireguard"),
			Config: warp.TunnelConfig{
				ClientID: "AQID",
				Interface: warp.InterfaceInfo{
					Addresses: warp.InterfaceAddress{V4: "172.16.0.2", V6: "2606:4700:110::2"},
				},
				Peers: []warp.PeerInfo{{
					PublicKey: warp.DefaultPeerPublicKey,
					Endpoint:  warp.EndpointInfo{Host: "engage.cloudflareclient.com:2408"},
				}},
			},
		})
	}))
	defer srv.Close()

	opts := cliOptions{
		token:             makeValidTeamToken("acme"),
		org:               "acme",
		userAgent:         "ios",
		hostname:          "my-box",
		apiBase:           srv.URL,
		outPath:           outFile,
		force:             true,
		allowInsecureHTTP: true,
	}
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), opts, strings.NewReader(""), &stdout, &stderr); err != nil {
		t.Fatalf("run: %v", err)
	}
	info, err := os.Stat(outFile)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("final file perm = %04o, want 0600", perm)
		}
		if !strings.Contains(stderr.String(), "(mode 0600)") {
			t.Fatalf("expected Unix stderr to report (mode 0600), got: %s", stderr.String())
		}
	} else {
		if strings.Contains(stderr.String(), "(mode 0600)") || !strings.Contains(stderr.String(), "NTFS ACL") {
			t.Fatalf("expected Windows stderr to warn about NTFS ACL instead of (mode 0600), got: %s", stderr.String())
		}
	}
	if strings.Contains(stderr.String(), "Team Token valid") || strings.Contains(stderr.String(), "signature verified by Cloudflare") {
		t.Fatalf("stderr should only state local payload/expiry check before registration: %s", stderr.String())
	}
	if !strings.Contains(stderr.String(), "not yet verified by Cloudflare") {
		t.Fatalf("expected accurate local-only check notice in stderr, got: %s", stderr.String())
	}
}

// TestSIGPIPEHelperProcess is invoked as a real child process by TestRunBrokenPipeSubprocessRollsBackDevice.
func TestSIGPIPEHelperProcess(t *testing.T) {
	if os.Getenv("ZT_SIGPIPE_HELPER") != "1" {
		return
	}
	ignoreSIGPIPE()
	opts := cliOptions{
		token:             os.Getenv("ZT_HELPER_TOKEN"),
		org:               "acme",
		userAgent:         "linux",
		hostname:          "sigpipe-node",
		apiBase:           os.Getenv("ZT_HELPER_API_BASE"),
		outPath:           "-",
		allowInsecureHTTP: true,
	}
	if err := run(context.Background(), opts, strings.NewReader(""), os.Stdout, os.Stderr); err != nil {
		os.Stderr.WriteString("Error: " + err.Error() + "\n")
		os.Exit(1)
	}
	os.Exit(0)
}

func TestRunBrokenPipeSubprocessRollsBackDevice(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SIGPIPE semantics are Unix-specific")
	}

	var deleted atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v0/reg":
			_ = json.NewEncoder(w).Encode(warp.RegistrationResponse{
				ID:         "dev-sigpipe-rollback",
				Token:      "tok-sigpipe",
				Name:       "sigpipe-node",
				TunnelType: "wireguard",
				Account:    warp.AccountInfo{ID: "acct-1", AccountType: "team", Organization: "acme"},
				Policy:     PolicyInfoForTest("wireguard"),
				Config: warp.TunnelConfig{
					ClientID: "AQID",
					Interface: warp.InterfaceInfo{
						Addresses: warp.InterfaceAddress{V4: "172.16.0.2"},
					},
					Peers: []warp.PeerInfo{{
						PublicKey: warp.DefaultPeerPublicKey,
						Endpoint:  warp.EndpointInfo{Host: "engage.cloudflareclient.com:2408"},
					}},
				},
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/v0/reg/dev-sigpipe-rollback":
			deleted.Store(true)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Create a real OS pipe and close the read end immediately so writing to fd 1 triggers SIGPIPE/EPIPE.
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	if err := rPipe.Close(); err != nil {
		t.Fatalf("close pipe read end: %v", err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestSIGPIPEHelperProcess$")
	cmd.Env = append(os.Environ(),
		"ZT_SIGPIPE_HELPER=1",
		"ZT_HELPER_API_BASE="+srv.URL,
		"ZT_HELPER_TOKEN="+makeValidTeamToken("acme"),
	)
	cmd.Stdout = wPipe
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		_ = wPipe.Close()
		t.Fatalf("start helper process: %v", err)
	}
	// Close parent's copy of write end so only the child owns fd 1.
	_ = wPipe.Close()

	waitErr := cmd.Wait()
	if waitErr == nil {
		t.Fatalf("expected non-zero exit when stdout pipe is closed; stderr=%s", stderrBuf.String())
	}
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("expected clean exit code 1 (not killed by SIGPIPE), got %v; stderr=%s", waitErr, stderrBuf.String())
	}
	if !deleted.Load() {
		t.Fatalf("expected remote device to be rolled back on real broken stdout pipe; stderr=%s", stderrBuf.String())
	}
	if !strings.Contains(stderrBuf.String(), "rolled back and deleted device dev-sigpipe-rollback") {
		t.Fatalf("expected rollback message in stderr, got: %s", stderrBuf.String())
	}
}

func TestRunBlockedRedirectNeverLeaksQuerySecretInCLIError(t *testing.T) {
	const placeholderSecret = "CLI_REDIRECT_SECRET_TOKEN_XYZ"
	for name, loc := range map[string]string{
		"well-formed cross-origin": "https://evil.example.com/auth?token=" + placeholderSecret,
		"malformed port":           "https://evil.example.com:badport/auth?token=" + placeholderSecret,
		"malformed scheme":         "://broken/auth?token=" + placeholderSecret,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", loc)
				w.WriteHeader(http.StatusTemporaryRedirect)
			}))
			defer srv.Close()

			opts := cliOptions{
				token:             makeValidTeamToken("acme"),
				org:               "acme",
				userAgent:         "linux",
				hostname:          "node-redirect",
				apiBase:           srv.URL,
				outPath:           "-",
				allowInsecureHTTP: true,
			}
			var stdout, stderr bytes.Buffer
			err := run(context.Background(), opts, strings.NewReader(""), &stdout, &stderr)
			if err == nil {
				t.Fatal("expected blocked redirect error")
			}
			combined := err.Error() + "\n" + stderr.String()
			if strings.Contains(combined, placeholderSecret) {
				t.Fatalf("CLI error/stderr leaked query secret for %q: %s", loc, combined)
			}
		})
	}
}

func TestRunNon2xxAPIErrorBodyNeverLeaksSecretInCLIOutput(t *testing.T) {
	const echoedSecret = "CLI_ECHOED_ERROR_BODY_SECRET_321"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"errors":[{"code":10001,"message":"invalid assertion ` + echoedSecret + `"}]}`))
	}))
	defer srv.Close()

	opts := cliOptions{
		token:             makeValidTeamToken("acme"),
		org:               "acme",
		userAgent:         "linux",
		hostname:          "node-errbody",
		apiBase:           srv.URL,
		outPath:           "-",
		allowInsecureHTTP: true,
	}
	var stdout, stderr bytes.Buffer
	err := run(context.Background(), opts, strings.NewReader(""), &stdout, &stderr)
	if err == nil {
		t.Fatal("expected HTTP 401 error")
	}
	combined := err.Error() + "\n" + stderr.String()
	if !strings.Contains(combined, "HTTP 401") || !strings.Contains(combined, "10001") {
		t.Fatalf("expected HTTP 401 and code 10001 in CLI error, got: %s", combined)
	}
	if strings.Contains(combined, echoedSecret) {
		t.Fatalf("CLI output leaked echoed secret from API error body: %s", combined)
	}
}

func TestRunPrivateKeyReuseAndPreflightValidation(t *testing.T) {
	t.Run("invalid --private-key fails preflight before API call and never leaks input", func(t *testing.T) {
		var apiHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			apiHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		const badSecret = "SUPER_SECRET_INVALID_PRIVKEY_12345"
		opts := cliOptions{
			token:             makeValidTeamToken("acme"),
			org:               "acme",
			userAgent:         "linux",
			hostname:          "node-priv-bad",
			privateKey:        badSecret + "!!!",
			apiBase:           srv.URL,
			outPath:           "-",
			allowInsecureHTTP: true,
		}
		var stdout, stderr bytes.Buffer
		err := run(context.Background(), opts, strings.NewReader(""), &stdout, &stderr)
		if err == nil {
			t.Fatal("expected error for invalid --private-key")
		}
		if apiHits.Load() != 0 {
			t.Fatalf("expected 0 API calls when --private-key preflight fails, got %d", apiHits.Load())
		}
		if strings.Contains(err.Error(), badSecret) || strings.Contains(stderr.String(), badSecret) {
			t.Fatalf("error output leaked --private-key input: %v", err)
		}
	})

	t.Run("valid --private-key registers derived public key and writes exact private key", func(t *testing.T) {
		wantKP, err := warp.GenerateKeyPair()
		if err != nil {
			t.Fatalf("GenerateKeyPair: %v", err)
		}

		var gotRegisteredPub string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				Key string `json:"key"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotRegisteredPub = body.Key
			_ = json.NewEncoder(w).Encode(warp.RegistrationResponse{
				ID:         "dev-priv-ok",
				Token:      "tok-priv-ok",
				Name:       "node-priv-ok",
				TunnelType: "wireguard",
				Account:    warp.AccountInfo{ID: "acct-1", AccountType: "team", Organization: "acme"},
				Policy:     PolicyInfoForTest("wireguard"),
				Config: warp.TunnelConfig{
					ClientID: "AQID",
					Interface: warp.InterfaceInfo{
						Addresses: warp.InterfaceAddress{V4: "172.16.0.2"},
					},
					Peers: []warp.PeerInfo{{
						PublicKey: warp.DefaultPeerPublicKey,
						Endpoint:  warp.EndpointInfo{V4: "162.159.193.1:0", Ports: []int{2408}},
					}},
				},
			})
		}))
		defer srv.Close()

		opts := cliOptions{
			token:             makeValidTeamToken("acme"),
			org:               "acme",
			userAgent:         "linux",
			hostname:          "node-priv-ok",
			privateKey:        wantKP.PrivateKey,
			apiBase:           srv.URL,
			outPath:           "-",
			allowInsecureHTTP: true,
		}
		var stdout, stderr bytes.Buffer
		if err := run(context.Background(), opts, strings.NewReader(""), &stdout, &stderr); err != nil {
			t.Fatalf("run: %v", err)
		}
		if gotRegisteredPub != wantKP.PublicKey {
			t.Fatalf("registered public key = %q, want %q", gotRegisteredPub, wantKP.PublicKey)
		}
		if !strings.Contains(stdout.String(), "PrivateKey = "+wantKP.PrivateKey+"\n") {
			t.Fatalf("rendered config missing supplied PrivateKey:\n%s", stdout.String())
		}
	})
}

func PolicyInfoForTest(proto string) warp.PolicyInfo {
	return warp.PolicyInfo{TunnelProtocol: proto}
}

func TestParseFlagsRejectsExtraPositionalArgsWithoutEchoing(t *testing.T) {
	const secretArg = "SENSITIVE_POSITIONAL_ARG_123"
	for _, args := range [][]string{
		{"--version", secretArg},
		{secretArg, "--out", "a.conf"},
	} {
		var errBuf bytes.Buffer
		_, err := parseFlags(args, &errBuf)
		if err == nil || !strings.Contains(err.Error(), "unexpected positional arguments") {
			t.Fatalf("parseFlags(%v) = %v, expected positional args error", args, err)
		}
		if strings.Contains(err.Error(), secretArg) || strings.Contains(errBuf.String(), secretArg) {
			t.Fatalf("parseFlags leaked positional arg in output: %v / %s", err, errBuf.String())
		}
	}
}

func TestExplicitEmptyPrivateKeyRejectedWithZeroAPICalls(t *testing.T) {
	var apiHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	for _, args := range [][]string{
		{"--private-key=", "--token", makeValidTeamToken("acme"), "--out", "-"},
		{"--private-key", "   ", "--token", makeValidTeamToken("acme"), "--out", "-"},
		{"--private-key", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "--token", "not-even-a-jwt", "--out", "-"},
	} {
		var errBuf bytes.Buffer
		opts, err := parseFlags(args, &errBuf)
		if err != nil {
			t.Fatalf("parseFlags(%v): %v", args, err)
		}
		opts.apiBase = srv.URL
		opts.allowInsecureHTTP = true

		var stdout, stderr bytes.Buffer
		runErr := run(context.Background(), opts, strings.NewReader(""), &stdout, &stderr)
		if runErr == nil || !strings.Contains(runErr.Error(), "private key") {
			t.Fatalf("expected private key error for %v, got %v", args, runErr)
		}
		if apiHits.Load() != 0 {
			t.Fatalf("expected 0 API calls for explicit empty --private-key, got %d", apiHits.Load())
		}
	}
}

func TestCLIValidationErrorsNeverLeakURLCredentials(t *testing.T) {
	const secret = "URL_CREDENTIAL_SECRET_555"
	cases := []struct {
		name string
		opts cliOptions
	}{
		{
			name: "invalid --proxy",
			opts: cliOptions{
				proxyURL: "://user:" + secret + "@bad-proxy",
				apiBase:  warp.DefaultAPIBase,
			},
		},
		{
			name: "unsupported --proxy scheme fails before token check without leaking credentials",
			opts: cliOptions{
				proxyURL: "ftp://user:" + secret + "@localhost:1234",
				token:    "invalid-token-should-not-be-reached",
				apiBase:  warp.DefaultAPIBase,
			},
		},
		{
			name: "invalid --api-base",
			opts: cliOptions{
				apiBase: "https://user:" + secret + "@api.cloudflareclient.com",
			},
		},
		{
			name: "invalid --org",
			opts: cliOptions{
				org:     "https://user:" + secret + "@acme.cloudflareaccess.com/warp",
				apiBase: warp.DefaultAPIBase,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			err := run(context.Background(), tc.opts, strings.NewReader(""), &stdout, &stderr)
			if err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
			combined := err.Error() + "\n" + stderr.String()
			if strings.Contains(combined, secret) {
				t.Fatalf("%s leaked credential in error/stderr: %s", tc.name, combined)
			}
			if tc.name == "unsupported --proxy scheme fails before token check without leaking credentials" &&
				!strings.Contains(err.Error(), "unsupported scheme") {
				t.Fatalf("expected unsupported proxy scheme error before token validation, got: %v", err)
			}
		})
	}

	for _, validProxy := range []string{
		"http://127.0.0.1:7890",
		"https://127.0.0.1:8443",
		"socks5://127.0.0.1:1080",
		"socks5h://127.0.0.1:1080",
	} {
		if _, err := buildTransport(validProxy); err != nil {
			t.Fatalf("buildTransport(%q) unexpectedly failed: %v", validProxy, err)
		}
	}
}

func TestOutputPathNormalizationAndPreflightErrors(t *testing.T) {
	t.Run("trimmed dash writes to stdout consistently without creating file", func(t *testing.T) {
		dir := t.TempDir()
		origWD, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chdir(dir); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chdir(origWD) })

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(warp.RegistrationResponse{
				ID:         "dev-dash",
				Token:      "tok-dash",
				Name:       "dash-box",
				TunnelType: "wireguard",
				Account:    warp.AccountInfo{ID: "acct-1", AccountType: "team", Organization: "acme"},
				Policy:     PolicyInfoForTest("wireguard"),
				Config: warp.TunnelConfig{
					ClientID:  "AQID",
					Interface: warp.InterfaceInfo{Addresses: warp.InterfaceAddress{V4: "172.16.0.2"}},
					Peers: []warp.PeerInfo{{
						PublicKey: warp.DefaultPeerPublicKey,
						Endpoint:  warp.EndpointInfo{V4: "162.159.193.1:0", Ports: []int{2408}},
					}},
				},
			})
		}))
		defer srv.Close()

		opts := cliOptions{
			token:             makeValidTeamToken("acme"),
			userAgent:         "linux",
			hostname:          "dash-box",
			apiBase:           srv.URL,
			outPath:           " - ",
			allowInsecureHTTP: true,
		}
		var stdout, stderr bytes.Buffer
		if err := run(context.Background(), opts, strings.NewReader(""), &stdout, &stderr); err != nil {
			t.Fatalf("run: %v", err)
		}
		if !strings.Contains(stdout.String(), "[Interface]") {
			t.Fatalf("expected config on stdout for --out ' - ', got: %q", stdout.String())
		}
		if _, err := os.Stat(filepath.Join(dir, "-")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected file '-' created on disk: %v", err)
		}
	})

	t.Run("directory target and non-ErrNotExist stat error fail preflight with 0 API calls", func(t *testing.T) {
		var apiHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			apiHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		dir := t.TempDir()
		existingDir := filepath.Join(dir, "adir")
		if err := os.Mkdir(existingDir, 0o700); err != nil {
			t.Fatal(err)
		}
		regularFile := filepath.Join(dir, "notadir")
		if err := os.WriteFile(regularFile, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}

		for name, outPath := range map[string]string{
			"existing directory": existingDir,
			"file as parent dir": filepath.Join(regularFile, "child.conf"),
		} {
			opts := cliOptions{
				token:             makeValidTeamToken("acme"),
				userAgent:         "linux",
				hostname:          "box",
				apiBase:           srv.URL,
				outPath:           outPath,
				force:             true,
				allowInsecureHTTP: true,
			}
			var stdout, stderr bytes.Buffer
			if err := run(context.Background(), opts, strings.NewReader(""), &stdout, &stderr); err == nil {
				t.Fatalf("expected preflight error for %s", name)
			}
		}
		if apiHits.Load() != 0 {
			t.Fatalf("expected 0 API calls on preflight path errors, got %d", apiHits.Load())
		}
	})
}

func TestAuthPriorityEnvTokenVsExplicitOTPAndConflicts(t *testing.T) {
	t.Run("explicit --org and --email OTP wins over expired CF_WARP_TOKEN env", func(t *testing.T) {
		validJWT := makeValidTeamToken("demo")
		expiredHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
		expiredPayload, _ := json.Marshal(map[string]any{
			"type": "app", "warp": true, "email": "old@example.com",
			"iss": "https://demo.cloudflareaccess.com", "exp": time.Now().Add(-60 * time.Second).Unix(),
		})
		expiredEnvJWT := expiredHdr + "." + base64.RawURLEncoding.EncodeToString(expiredPayload) + "." + base64.RawURLEncoding.EncodeToString([]byte("dummy-sig-bytes-1234567890"))

		var otpHit atomic.Bool
		accessSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/warp":
				otpHit.Store(true)
				fmt.Fprint(w, `<form method="POST" action="/email"><input name="email"></form>`)
			case "/email":
				fmt.Fprint(w, `<form method="POST" action="/cb"><input name="code"></form>`)
			case "/cb":
				fmt.Fprintf(w, `<a href="com.cloudflare.warp://demo.cloudflareaccess.com/auth?token=%s">ok</a>`, validJWT)
			}
		}))
		defer accessSrv.Close()

		warpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(warp.RegistrationResponse{
				ID:         "dev-otp-wins",
				Token:      "tok-otp-wins",
				Name:       "otp-node",
				TunnelType: "wireguard",
				Account:    warp.AccountInfo{ID: "acct-1", AccountType: "team", Organization: "demo"},
				Policy:     PolicyInfoForTest("wireguard"),
				Config: warp.TunnelConfig{
					ClientID:  "AQID",
					Interface: warp.InterfaceInfo{Addresses: warp.InterfaceAddress{V4: "172.16.0.2"}},
					Peers: []warp.PeerInfo{{
						PublicKey: warp.DefaultPeerPublicKey,
						Endpoint:  warp.EndpointInfo{V4: "162.159.193.1:0", Ports: []int{2408}},
					}},
				},
			})
		}))
		defer warpSrv.Close()

		opts := cliOptions{
			org:               "demo",
			email:             "bob@example.com",
			envToken:          expiredEnvJWT,
			userAgent:         "linux",
			hostname:          "otp-node",
			apiBase:           warpSrv.URL,
			accessBaseURL:     accessSrv.URL,
			outPath:           "-",
			allowInsecureHTTP: true,
		}
		var stdout, stderr bytes.Buffer
		// Supply verification code WITHOUT trailing newline to also verify EOF with content succeeds (Item 06).
		if err := run(context.Background(), opts, strings.NewReader("654321"), &stdout, &stderr); err != nil {
			t.Fatalf("expected explicit OTP flow to beat expired envToken, got: %v", err)
		}
		if !otpHit.Load() || !strings.Contains(stdout.String(), "Endpoint = 162.159.193.1:2408") {
			t.Fatalf("OTP flow did not execute cleanly: otpHit=%v stdout=%s", otpHit.Load(), stdout.String())
		}
	})

	t.Run("explicit --token combined with --email fails as conflict", func(t *testing.T) {
		opts := cliOptions{
			token:             makeValidTeamToken("demo"),
			tokenSet:          true,
			org:               "demo",
			email:             "bob@example.com",
			apiBase:           warp.DefaultAPIBase,
			outPath:           "-",
			allowInsecureHTTP: true,
		}
		var stdout, stderr bytes.Buffer
		err := run(context.Background(), opts, strings.NewReader(""), &stdout, &stderr)
		if err == nil || !strings.Contains(err.Error(), "conflicting") {
			t.Fatalf("expected conflicting flags error, got %v", err)
		}
	})

	t.Run("empty EOF at OTP code prompt aborts without submitting empty code", func(t *testing.T) {
		var callbackHits atomic.Int32
		accessSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/warp":
				fmt.Fprint(w, `<form method="POST" action="/email"><input name="email"></form>`)
			case "/email":
				fmt.Fprint(w, `<form method="POST" action="/cb"><input name="code"></form>`)
			case "/cb":
				callbackHits.Add(1)
				w.WriteHeader(http.StatusOK)
			}
		}))
		defer accessSrv.Close()

		opts := cliOptions{
			org:               "demo",
			email:             "bob@example.com",
			userAgent:         "linux",
			hostname:          "eof-node",
			apiBase:           accessSrv.URL,
			accessBaseURL:     accessSrv.URL,
			outPath:           "-",
			allowInsecureHTTP: true,
		}
		var stdout, stderr bytes.Buffer
		err := run(context.Background(), opts, strings.NewReader(""), &stdout, &stderr)
		if err == nil || !strings.Contains(err.Error(), "EOF") {
			t.Fatalf("expected EOF abort error, got %v", err)
		}
		if callbackHits.Load() != 0 {
			t.Fatalf("expected 0 OTP callback submissions on empty EOF, got %d", callbackHits.Load())
		}
	})
}

func TestLogOutputEscapesControlCharsInJWTClaims(t *testing.T) {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	raw, _ := json.Marshal(map[string]any{
		"type":  "app",
		"warp":  true,
		"email": "evil@example.com\n[ok] FORGED LINE",
		"iss":   "https://acme.cloudflareaccess.com",
		"exp":   time.Now().Add(60 * time.Second).Unix(),
	})
	tok := hdr + "." + base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString([]byte("dummy-sig-bytes-1234567890"))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(warp.RegistrationResponse{
			ID:         "dev-esc",
			Token:      "tok-esc",
			Name:       "esc-box",
			TunnelType: "wireguard",
			Account:    warp.AccountInfo{ID: "acct-1", AccountType: "team", Organization: "acme"},
			Policy:     PolicyInfoForTest("wireguard"),
			Config: warp.TunnelConfig{
				ClientID:  "AQID",
				Interface: warp.InterfaceInfo{Addresses: warp.InterfaceAddress{V4: "172.16.0.2"}},
				Peers: []warp.PeerInfo{{
					PublicKey: warp.DefaultPeerPublicKey,
					Endpoint:  warp.EndpointInfo{V4: "162.159.193.1:0", Ports: []int{2408}},
				}},
			},
		})
	}))
	defer srv.Close()

	opts := cliOptions{
		token:             tok,
		userAgent:         "linux",
		hostname:          "esc-box",
		apiBase:           srv.URL,
		outPath:           "-",
		allowInsecureHTTP: true,
	}
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), opts, strings.NewReader(""), &stdout, &stderr); err != nil {
		t.Fatalf("run: %v", err)
	}
	if strings.Contains(stderr.String(), "\n[ok] FORGED LINE") {
		t.Fatalf("stderr allowed unescaped newline log injection:\n%s", stderr.String())
	}
	if !strings.Contains(stderr.String(), `\x0a[ok] FORGED LINE`) {
		t.Fatalf("expected escaped newline in stderr:\n%s", stderr.String())
	}
}

// TestSIGINTHelperProcess is invoked as a real child process by TestRunSIGINTCancelsOpenStdinPrompts.
func TestSIGINTHelperProcess(t *testing.T) {
	mode := os.Getenv("ZT_SIGINT_HELPER")
	if mode == "" {
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	opts := cliOptions{
		userAgent:         "linux",
		userAgentSet:      true,
		hostname:          "sigint-node",
		apiBase:           os.Getenv("ZT_HELPER_API_BASE"),
		accessBaseURL:     os.Getenv("ZT_HELPER_ACCESS_BASE"),
		outPath:           "-",
		allowInsecureHTTP: true,
	}
	if mode == "otp" {
		opts.org = "demo"
		opts.email = "bob@example.com"
	}
	if err := run(ctx, opts, os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func TestRunSIGINTCancelsOpenStdinPrompts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SIGINT subprocess test is Unix-specific")
	}

	var otpCallbackHits atomic.Int32
	accessSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/warp":
			fmt.Fprint(w, `<form method="POST" action="/email"><input name="email"></form>`)
		case "/email":
			fmt.Fprint(w, `<form method="POST" action="/cb"><input name="code"></form>`)
		case "/cb":
			otpCallbackHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer accessSrv.Close()

	cases := []struct {
		name       string
		mode       string
		waitPrompt string
	}{
		{name: "menu prompt", mode: "menu", waitPrompt: "Choice [1/2]"},
		{name: "OTP verification code prompt", mode: "otp", waitPrompt: "[3/3] Enter verification code"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inR, inW, err := os.Pipe()
			if err != nil {
				t.Fatalf("stdin pipe: %v", err)
			}
			defer inW.Close() // Keep stdin OPEN while sending SIGINT!

			errR, errW, err := os.Pipe()
			if err != nil {
				_ = inR.Close()
				t.Fatalf("stderr pipe: %v", err)
			}

			cmd := exec.Command(os.Args[0], "-test.run=^TestSIGINTHelperProcess$")
			cmd.Env = append(os.Environ(),
				"ZT_SIGINT_HELPER="+tc.mode,
				"ZT_HELPER_API_BASE="+accessSrv.URL,
				"ZT_HELPER_ACCESS_BASE="+accessSrv.URL,
			)
			cmd.Stdin = inR
			cmd.Stderr = errW
			if err := cmd.Start(); err != nil {
				_ = inR.Close()
				_ = errW.Close()
				_ = errR.Close()
				t.Fatalf("start helper: %v", err)
			}
			_ = inR.Close()
			_ = errW.Close()

			// Read stderr concurrently until the expected prompt appears.
			promptReady := make(chan struct{})
			var stderrBuf bytes.Buffer
			go func() {
				buf := make([]byte, 512)
				signaled := false
				for {
					n, rerr := errR.Read(buf)
					if n > 0 {
						stderrBuf.Write(buf[:n])
						if !signaled && strings.Contains(stderrBuf.String(), tc.waitPrompt) {
							signaled = true
							close(promptReady)
						}
					}
					if rerr != nil {
						return
					}
				}
			}()

			select {
			case <-promptReady:
			case <-time.After(3 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatalf("timed out waiting for prompt %q; stderr=%s", tc.waitPrompt, stderrBuf.String())
			}

			// Send SIGINT while stdin (inW) remains open.
			if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
				_ = cmd.Process.Kill()
				t.Fatalf("signal SIGINT: %v", err)
			}

			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()

			select {
			case waitErr := <-done:
				if waitErr == nil {
					t.Fatalf("expected non-zero exit after SIGINT, got nil")
				}
			case <-time.After(1 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatalf("process hung for >1s after SIGINT with open stdin; stderr=%s", stderrBuf.String())
			}
			_ = errR.Close()
		})
	}

	if otpCallbackHits.Load() != 0 {
		t.Fatalf("expected 0 OTP callback submissions after SIGINT, got %d", otpCallbackHits.Load())
	}
}

func TestLineReaderCancelReleasesReaderOnOpenPipe(t *testing.T) {
	t.Run("os.Pipe with write end open cancels cleanly with no leaked goroutines", func(t *testing.T) {
		rPipe, wPipe, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe: %v", err)
		}
		defer rPipe.Close()
		defer wPipe.Close() // keep write end open

		before := runtime.NumGoroutine()
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()

		lr := newLineReader(rPipe)
		_, rerr := lr.readLine(ctx)
		if !errors.Is(rerr, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", rerr)
		}
		time.Sleep(20 * time.Millisecond)
		if after := runtime.NumGoroutine(); after > before {
			t.Fatalf("goroutine count grew after cancel on open os.Pipe: before=%d after=%d", before, after)
		}
	})

	t.Run("fallback io.Pipe with closeOnCancel unblocks and exits reader goroutine", func(t *testing.T) {
		rPipe, wPipe := io.Pipe()
		defer wPipe.Close() // keep write end open

		before := runtime.NumGoroutine()
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()

		lr := newLineReader(rPipe)
		lr.closeOnCancel = true
		_, rerr := lr.readLine(ctx)
		if !errors.Is(rerr, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", rerr)
		}
		// readLineFallback waits for <-ch when closeOnCancel unblocks the pipe,
		// so the reader goroutine is already exited on return.
		time.Sleep(20 * time.Millisecond)
		if after := runtime.NumGoroutine(); after > before {
			t.Fatalf("fallback reader goroutine leaked after cancel: before=%d after=%d", before, after)
		}
	})

	t.Run("fallback file path initializes bufio.Reader once and preserves consecutive lines", func(t *testing.T) {
		tmpFile, err := os.CreateTemp(t.TempDir(), "two-lines-*.txt")
		if err != nil {
			t.Fatalf("CreateTemp: %v", err)
		}
		defer tmpFile.Close()
		if _, err := tmpFile.WriteString("first-line\nsecond-line\n"); err != nil {
			t.Fatalf("WriteString: %v", err)
		}
		if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
			t.Fatalf("Seek: %v", err)
		}

		origWait := waitFileReadableFn
		waitFileReadableFn = func(context.Context, *os.File) (bool, error) {
			return false, errWaitUnsupported
		}
		t.Cleanup(func() { waitFileReadableFn = origWait })

		lr := newLineReader(tmpFile)
		line1, err := lr.readLine(context.Background())
		if err != nil || line1 != "first-line\n" {
			t.Fatalf("first readLine = (%q, %v), want (%q, nil)", line1, err, "first-line\n")
		}
		line2, err := lr.readLine(context.Background())
		if err != nil || line2 != "second-line\n" {
			t.Fatalf("second readLine = (%q, %v), want (%q, nil)", line2, err, "second-line\n")
		}
		if _, err := lr.readLine(context.Background()); !errors.Is(err, io.EOF) {
			t.Fatalf("third readLine err = %v, want io.EOF", err)
		}
		if lr.file != tmpFile {
			t.Fatalf("expected lr.file handle to be preserved for platform cancellation")
		}
	})
}
