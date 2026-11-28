package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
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
		// Make target path an existing directory so WriteFile(overwrite=true) fails on os.Rename.
		targetDir := filepath.Join(dir, "is-a-dir.conf")
		if err := os.Mkdir(targetDir, 0o700); err != nil {
			t.Fatal(err)
		}

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v0/reg":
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

func PolicyInfoForTest(proto string) warp.PolicyInfo {
	return warp.PolicyInfo{TunnelProtocol: proto}
}
