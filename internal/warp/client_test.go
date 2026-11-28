package warp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HappyLeslieAlexander/zerotrust-to-wireguard/internal/profile"
)

func newTestClient(srv *httptest.Server, prof profile.ClientProfile) *Client {
	cli := NewClient(srv.URL, prof, srv.Client())
	cli.AllowInsecureHTTP = true
	cli.Sleep = func(context.Context, time.Duration) error { return nil }
	return cli
}

func TestValidateAPIBaseRequiresHTTPS(t *testing.T) {
	if _, err := ValidateAPIBase("https://api.cloudflareclient.com", false); err != nil {
		t.Fatalf("expected HTTPS API base to succeed, got %v", err)
	}
	if _, err := ValidateAPIBase("http://api.cloudflareclient.com", false); err == nil {
		t.Fatalf("expected plaintext HTTP API base to fail")
	}
	if _, err := ValidateAPIBase("https://user:pass@api.cloudflareclient.com", false); err == nil {
		t.Fatalf("expected API base with credentials to fail")
	}
}

func TestGenerateAndReuseKeyPair(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	if len(kp.PrivateKey) != 44 || len(kp.PublicKey) != 44 {
		t.Fatalf("unexpected key lengths: priv=%d pub=%d", len(kp.PrivateKey), len(kp.PublicKey))
	}

	reused, err := KeyPairFromPrivateKey(kp.PrivateKey)
	if err != nil {
		t.Fatalf("KeyPairFromPrivateKey: %v", err)
	}
	if reused.PublicKey != kp.PublicKey {
		t.Fatalf("derived public key mismatch: got %q, want %q", reused.PublicKey, kp.PublicKey)
	}

	if _, err := KeyPairFromPrivateKey("not-valid-base64!!!"); err == nil {
		t.Fatalf("expected invalid base64 to fail")
	}
	if _, err := KeyPairFromPrivateKey("AAAA"); err == nil {
		t.Fatalf("expected short key to fail")
	}
}

func TestRegisterWireGuardSuccessAndHeaders(t *testing.T) {
	var gotUA, gotCFVer, gotJWT string
	var gotBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v0/reg" {
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		gotUA = r.Header.Get("User-Agent")
		gotCFVer = r.Header.Get("CF-Client-Version")
		gotJWT = r.Header.Get("Cf-Access-Jwt-Assertion")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)

		_ = json.NewEncoder(w).Encode(RegistrationResponse{
			ID:         "dev-wg-1",
			Token:      "dev-token-1",
			Name:       "my-prod-linux",
			TunnelType: "wireguard",
			Account:    AccountInfo{ID: "acct-1", AccountType: "team", Organization: "acme"},
			Policy:     PolicyInfo{TunnelProtocol: "wireguard"},
			Config: TunnelConfig{
				ClientID: "AQID", // 3 bytes: [1, 2, 3]
				Interface: InterfaceInfo{
					Addresses: InterfaceAddress{V4: "172.16.0.2", V6: "2606:4700:110::2"},
				},
				Peers: []PeerInfo{{
					PublicKey: DefaultPeerPublicKey,
					Endpoint:  EndpointInfo{Host: "engage.cloudflareclient.com:2408"},
				}},
			},
		})
	}))
	defer srv.Close()

	prof := profile.Resolve("linux", "", "")
	cli := newTestClient(srv, prof)
	resp, err := cli.RegisterWireGuard(context.Background(), RegisterOptions{
		TeamToken:  "jwt-abc",
		PublicKey:  "pub-key-123",
		DeviceName: "my-prod-linux",
		OSVersion:  "6.8.0",
	})
	if err != nil {
		t.Fatalf("RegisterWireGuard: %v", err)
	}
	if gotUA != "WARP for Linux" {
		t.Errorf("User-Agent = %q, want WARP for Linux", gotUA)
	}
	if gotCFVer != "l-"+profile.LatestDesktopVersion {
		t.Errorf("CF-Client-Version = %q, want l-%s", gotCFVer, profile.LatestDesktopVersion)
	}
	if gotJWT != "jwt-abc" {
		t.Errorf("Cf-Access-Jwt-Assertion = %q, want jwt-abc", gotJWT)
	}
	if gotBody["name"] != "my-prod-linux" || gotBody["type"] != "Linux" || gotBody["tunnel_type"] != "wireguard" {
		t.Errorf("unexpected registration body: %+v", gotBody)
	}
	if resp.Name != "my-prod-linux" {
		t.Errorf("resp.Name = %q, want my-prod-linux", resp.Name)
	}
}

func TestRegisterWireGuardBlocksRedirectsOnMutatingMethods(t *testing.T) {
	var evilHits atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer evil.Close()

	t.Run("POST cross-origin redirect blocked without leaking token", func(t *testing.T) {
		const secretQuery = "SECRET_REDIRECT_QUERY_TOKEN"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, evil.URL+"/steal?token="+secretQuery, http.StatusTemporaryRedirect)
		}))
		defer srv.Close()

		cli := newTestClient(srv, profile.Default())
		_, err := cli.RegisterWireGuard(context.Background(), RegisterOptions{
			TeamToken: "secret-team-jwt",
			PublicKey: "pub-123",
		})
		if err == nil || !strings.Contains(err.Error(), "blocked redirect on POST") {
			t.Fatalf("expected POST redirect block error, got %v", err)
		}
		if strings.Contains(err.Error(), secretQuery) {
			t.Fatalf("error leaked redirect query: %v", err)
		}
		if evilHits.Load() != 0 {
			t.Fatalf("evil host received %d requests (JWT leaked!), want 0", evilHits.Load())
		}
	})

	t.Run("DELETE same-origin 302 does not downgrade to GET 200 and falsely succeed", func(t *testing.T) {
		var getFollowed atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodDelete:
				http.Redirect(w, r, "/v0/reg/dev-1", http.StatusFound)
			case http.MethodGet:
				getFollowed.Store(true)
				w.WriteHeader(http.StatusOK)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		cli := newTestClient(srv, profile.Default())
		err := cli.DeleteDevice(context.Background(), "dev-1", "acct-1", "tok-1")
		if err == nil || !strings.Contains(err.Error(), "blocked redirect on DELETE") {
			t.Fatalf("expected blocked redirect error on DELETE 302, got %v", err)
		}
		if getFollowed.Load() {
			t.Fatal("DELETE 302 was unexpectedly followed as GET")
		}
	})

	t.Run("GET cross-origin redirect blocked", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, evil.URL+"/leak-auth", http.StatusFound)
		}))
		defer srv.Close()

		cli := newTestClient(srv, profile.Default())
		_, err := cli.getDevice(context.Background(), "dev-1", "acct-1", "tok-1")
		if err == nil || !strings.Contains(err.Error(), "cross-origin redirect") {
			t.Fatalf("expected cross-origin redirect error on GET, got %v", err)
		}
		if evilHits.Load() != 0 {
			t.Fatalf("evil host received %d requests, want 0", evilHits.Load())
		}
	})

	t.Run("GET malformed Location with token never leaks token", func(t *testing.T) {
		const secretQuery = "MALFORMED_WARP_LOC_SECRET_456"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "https://evil.example.com:badport/auth?token="+secretQuery)
			w.WriteHeader(http.StatusFound)
		}))
		defer srv.Close()

		cli := newTestClient(srv, profile.Default())
		_, err := cli.getDevice(context.Background(), "dev-1", "acct-1", "tok-1")
		if err == nil || (!strings.Contains(err.Error(), "malformed Location") && !strings.Contains(err.Error(), "HTTP transport or redirect error")) {
			t.Fatalf("expected sanitized redirect error, got %v", err)
		}
		if strings.Contains(err.Error(), secretQuery) {
			t.Fatalf("error leaked secret from malformed Location: %v", err)
		}
	})

	t.Run("POST malformed Location with token never leaks token", func(t *testing.T) {
		const secretQuery = "MALFORMED_POST_LOC_SECRET_789"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "://bad/auth?token="+secretQuery)
			w.WriteHeader(http.StatusTemporaryRedirect)
		}))
		defer srv.Close()

		cli := newTestClient(srv, profile.Default())
		_, err := cli.RegisterWireGuard(context.Background(), RegisterOptions{
			TeamToken: "jwt-123",
			PublicKey: "pub-123",
		})
		if err == nil || (!strings.Contains(err.Error(), "blocked redirect on POST") && !strings.Contains(err.Error(), "HTTP transport or redirect error")) {
			t.Fatalf("expected sanitized POST redirect error, got %v", err)
		}
		if strings.Contains(err.Error(), secretQuery) {
			t.Fatalf("error leaked secret from malformed POST Location: %v", err)
		}
	})
}

func TestRegisterWireGuardRejectsPlainHTTPByDefault(t *testing.T) {
	cli := NewClient("http://api.cloudflareclient.com", profile.Default(), nil)
	_, err := cli.RegisterWireGuard(context.Background(), RegisterOptions{
		TeamToken: "jwt-123",
		PublicKey: "pub-123",
	})
	if err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("expected https requirement error, got %v", err)
	}
}

func TestRegisterWireGuardMasqueAutoDeletes(t *testing.T) {
	var mu sync.Mutex
	var deletedPath, deletedAuth string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v0/reg":
			_ = json.NewEncoder(w).Encode(RegistrationResponse{
				ID:         "dev-masque-99",
				Token:      "tok-masque-99",
				Name:       "my-host",
				TunnelType: "wireguard",
				Account:    AccountInfo{ID: "acct-zt", AccountType: "team", Organization: "acme"},
				Policy:     PolicyInfo{TunnelProtocol: "masque"},
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/v0/reg/dev-masque-99":
			mu.Lock()
			deletedPath = r.URL.Path
			deletedAuth = r.Header.Get("Authorization")
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cli := newTestClient(srv, profile.Default())
	_, err := cli.RegisterWireGuard(context.Background(), RegisterOptions{
		TeamToken:  "jwt-123",
		PublicKey:  "pub-123",
		DeviceName: "my-host",
	})
	if !errors.Is(err, ErrMasquePolicy) {
		t.Fatalf("expected ErrMasquePolicy, got %v", err)
	}
	if !strings.Contains(err.Error(), "auto-deleted device dev-masque-99") {
		t.Fatalf("expected auto-deleted message, got %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if deletedPath != "/v0/reg/dev-masque-99" || deletedAuth != "Bearer tok-masque-99" {
		t.Fatalf("device was not deleted properly: path=%q auth=%q", deletedPath, deletedAuth)
	}
}

func TestRegisterWireGuardMasqueDetectedViaGetFallbackAndAccountDeleteFallback(t *testing.T) {
	var deletePaths []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v0/reg":
			_ = json.NewEncoder(w).Encode(RegistrationResponse{
				ID:      "dev-2",
				Token:   "tok-2",
				Account: AccountInfo{ID: "acct-2", AccountType: "team", Organization: "acme"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v0/reg/dev-2":
			_ = json.NewEncoder(w).Encode(RegistrationResponse{
				ID:     "dev-2",
				Policy: PolicyInfo{TunnelProtocol: "masque"},
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/v0/reg/dev-2":
			deletePaths = append(deletePaths, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodDelete && r.URL.Path == "/v0/accounts/acct-2/reg/dev-2":
			deletePaths = append(deletePaths, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cli := newTestClient(srv, profile.Default())
	_, err := cli.RegisterWireGuard(context.Background(), RegisterOptions{
		TeamToken: "jwt-123",
		PublicKey: "pub-123",
	})
	if !errors.Is(err, ErrMasquePolicy) {
		t.Fatalf("expected ErrMasquePolicy, got %v", err)
	}
	if len(deletePaths) != 2 || deletePaths[1] != "/v0/accounts/acct-2/reg/dev-2" {
		t.Fatalf("expected account-scoped DELETE fallback, got %v", deletePaths)
	}
}

func TestRegisterWireGuardUnconfirmedProtocolFailsClosedAndDeletes(t *testing.T) {
	t.Run("GET verification error is preserved and triggers cleanup", func(t *testing.T) {
		deleted := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v0/reg":
				_ = json.NewEncoder(w).Encode(RegistrationResponse{
					ID:         "dev-err-get",
					Token:      "tok-err-get",
					TunnelType: "wireguard",
					Account:    AccountInfo{ID: "acct-1", AccountType: "team", Organization: "acme"},
				})
			case r.Method == http.MethodGet && r.URL.Path == "/v0/reg/dev-err-get":
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("backend failure"))
			case r.Method == http.MethodDelete && r.URL.Path == "/v0/reg/dev-err-get":
				deleted = true
				w.WriteHeader(http.StatusNoContent)
			}
		}))
		defer srv.Close()

		cli := newTestClient(srv, profile.Default())
		_, err := cli.RegisterWireGuard(context.Background(), RegisterOptions{
			TeamToken: "jwt-123",
			PublicKey: "pub-123",
		})
		if !errors.Is(err, ErrProtocolUnconfirmed) {
			t.Fatalf("expected ErrProtocolUnconfirmed, got %v", err)
		}
		if !strings.Contains(err.Error(), "HTTP 500") {
			t.Fatalf("expected underlying GET HTTP 500 error to be preserved, got %v", err)
		}
		if !deleted {
			t.Fatalf("expected device to be auto-deleted when GET verification fails")
		}
	})

	t.Run("both protocol fields empty on GET triggers fail-closed cleanup", func(t *testing.T) {
		deleted := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v0/reg":
				_ = json.NewEncoder(w).Encode(RegistrationResponse{
					ID:         "dev-empty-proto",
					Token:      "tok-empty-proto",
					TunnelType: "wireguard", // POST echo must not bypass empty GET
					Account:    AccountInfo{ID: "acct-1", AccountType: "team", Organization: "acme"},
				})
			case r.Method == http.MethodGet && r.URL.Path == "/v0/reg/dev-empty-proto":
				_ = json.NewEncoder(w).Encode(RegistrationResponse{
					ID: "dev-empty-proto",
				})
			case r.Method == http.MethodDelete && r.URL.Path == "/v0/reg/dev-empty-proto":
				deleted = true
				w.WriteHeader(http.StatusNoContent)
			}
		}))
		defer srv.Close()

		cli := newTestClient(srv, profile.Default())
		_, err := cli.RegisterWireGuard(context.Background(), RegisterOptions{
			TeamToken: "jwt-123",
			PublicKey: "pub-123",
		})
		if !errors.Is(err, ErrProtocolUnconfirmed) {
			t.Fatalf("expected ErrProtocolUnconfirmed, got %v", err)
		}
		if !deleted {
			t.Fatalf("expected device to be auto-deleted when protocol cannot be confirmed")
		}
	})
}

func TestRegisterWireGuardFreeAccountFallbackAutoDeletes(t *testing.T) {
	deleted := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v0/reg":
			_ = json.NewEncoder(w).Encode(RegistrationResponse{
				ID:      "dev-free",
				Token:   "tok-free",
				Account: AccountInfo{AccountType: "free"},
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/v0/reg/dev-free":
			deleted = true
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()

	cli := newTestClient(srv, profile.Default())
	_, err := cli.RegisterWireGuard(context.Background(), RegisterOptions{
		TeamToken: "expired-jwt",
		PublicKey: "pub-123",
	})
	if !errors.Is(err, ErrNotTeamAccount) {
		t.Fatalf("expected ErrNotTeamAccount, got %v", err)
	}
	if !deleted {
		t.Fatalf("expected misregistered free device to be auto-deleted")
	}
}

func TestRegisterWireGuardPatchesCustomHostnameIfPostIgnored(t *testing.T) {
	patchCalled := false
	var patchName string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v0/reg":
			_ = json.NewEncoder(w).Encode(RegistrationResponse{
				ID:         "dev-patch-1",
				Token:      "tok-patch-1",
				Name:       "",
				TunnelType: "wireguard",
				Account:    AccountInfo{ID: "acct-1", AccountType: "team", Organization: "acme"},
				Policy:     PolicyInfo{TunnelProtocol: "wireguard"},
				Config: TunnelConfig{
					ClientID:  "AQID",
					Interface: InterfaceInfo{Addresses: InterfaceAddress{V4: "172.16.0.2"}},
				},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/v0/reg/dev-patch-1":
			patchCalled = true
			var body patchDevicePayload
			_ = json.NewDecoder(r.Body).Decode(&body)
			patchName = body.Name
			_ = json.NewEncoder(w).Encode(RegistrationResponse{
				ID:         "dev-patch-1",
				Name:       body.Name,
				TunnelType: "wireguard",
				Policy:     PolicyInfo{TunnelProtocol: "wireguard"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cli := newTestClient(srv, profile.Default())
	resp, err := cli.RegisterWireGuard(context.Background(), RegisterOptions{
		TeamToken:  "jwt-123",
		PublicKey:  "pub-123",
		DeviceName: "custom-router-01",
	})
	if err != nil {
		t.Fatalf("RegisterWireGuard: %v", err)
	}
	if !patchCalled || patchName != "custom-router-01" {
		t.Fatalf("expected PATCH with custom hostname, called=%v name=%q", patchCalled, patchName)
	}
	if resp.Name != "custom-router-01" {
		t.Fatalf("resp.Name = %q, want custom-router-01", resp.Name)
	}
}

func TestRegisterWireGuardCustomHostnameConfirmationViaGetAndMismatchCleanup(t *testing.T) {
	t.Run("PATCH returning empty body confirms via GET", func(t *testing.T) {
		getCalled := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v0/reg":
				_ = json.NewEncoder(w).Encode(RegistrationResponse{
					ID:         "dev-name-get-ok",
					Token:      "tok-1",
					Name:       "",
					TunnelType: "wireguard",
					Account:    AccountInfo{ID: "acct-1", AccountType: "team", Organization: "acme"},
					Policy:     PolicyInfo{TunnelProtocol: "wireguard"},
					Config: TunnelConfig{
						ClientID:  "AQID",
						Interface: InterfaceInfo{Addresses: InterfaceAddress{V4: "172.16.0.2"}},
					},
				})
			case r.Method == http.MethodPatch && r.URL.Path == "/v0/reg/dev-name-get-ok":
				w.WriteHeader(http.StatusNoContent)
			case r.Method == http.MethodGet && r.URL.Path == "/v0/reg/dev-name-get-ok":
				getCalled = true
				_ = json.NewEncoder(w).Encode(RegistrationResponse{
					ID:         "dev-name-get-ok",
					Name:       "verified-host",
					TunnelType: "wireguard",
					Policy:     PolicyInfo{TunnelProtocol: "wireguard"},
				})
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		cli := newTestClient(srv, profile.Default())
		resp, err := cli.RegisterWireGuard(context.Background(), RegisterOptions{
			TeamToken:  "jwt-123",
			PublicKey:  "pub-123",
			DeviceName: "verified-host",
		})
		if err != nil {
			t.Fatalf("RegisterWireGuard: %v", err)
		}
		if !getCalled {
			t.Fatal("expected GET confirmation call after empty PATCH response")
		}
		if resp.Name != "verified-host" {
			t.Fatalf("resp.Name = %q, want verified-host", resp.Name)
		}
	})

	t.Run("PATCH returning stale name fails and auto-deletes device", func(t *testing.T) {
		deleted := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v0/reg":
				_ = json.NewEncoder(w).Encode(RegistrationResponse{
					ID:         "dev-stale-name",
					Token:      "tok-stale",
					Name:       "old-name",
					TunnelType: "wireguard",
					Account:    AccountInfo{ID: "acct-1", AccountType: "team", Organization: "acme"},
					Policy:     PolicyInfo{TunnelProtocol: "wireguard"},
				})
			case r.Method == http.MethodPatch && r.URL.Path == "/v0/reg/dev-stale-name":
				_ = json.NewEncoder(w).Encode(RegistrationResponse{
					ID:         "dev-stale-name",
					Name:       "old-name",
					TunnelType: "wireguard",
					Policy:     PolicyInfo{TunnelProtocol: "wireguard"},
				})
			case r.Method == http.MethodDelete && r.URL.Path == "/v0/reg/dev-stale-name":
				deleted = true
				w.WriteHeader(http.StatusNoContent)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		cli := newTestClient(srv, profile.Default())
		_, err := cli.RegisterWireGuard(context.Background(), RegisterOptions{
			TeamToken:  "jwt-123",
			PublicKey:  "pub-123",
			DeviceName: "desired-host",
		})
		if !errors.Is(err, ErrDeviceNameUnconfirmed) {
			t.Fatalf("expected ErrDeviceNameUnconfirmed, got %v", err)
		}
		if !strings.Contains(err.Error(), "old-name") || !deleted {
			t.Fatalf("expected reported stale name and auto-delete; deleted=%v err=%v", deleted, err)
		}
	})

	t.Run("PATCH empty + GET still empty fails and auto-deletes device", func(t *testing.T) {
		deleted := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v0/reg":
				_ = json.NewEncoder(w).Encode(RegistrationResponse{
					ID:         "dev-empty-name",
					Token:      "tok-empty",
					Name:       "",
					TunnelType: "wireguard",
					Account:    AccountInfo{ID: "acct-1", AccountType: "team", Organization: "acme"},
					Policy:     PolicyInfo{TunnelProtocol: "wireguard"},
				})
			case r.Method == http.MethodPatch && r.URL.Path == "/v0/reg/dev-empty-name":
				w.WriteHeader(http.StatusNoContent)
			case r.Method == http.MethodGet && r.URL.Path == "/v0/reg/dev-empty-name":
				_ = json.NewEncoder(w).Encode(RegistrationResponse{
					ID:         "dev-empty-name",
					Name:       "",
					TunnelType: "wireguard",
					Policy:     PolicyInfo{TunnelProtocol: "wireguard"},
				})
			case r.Method == http.MethodDelete && r.URL.Path == "/v0/reg/dev-empty-name":
				deleted = true
				w.WriteHeader(http.StatusNoContent)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		cli := newTestClient(srv, profile.Default())
		_, err := cli.RegisterWireGuard(context.Background(), RegisterOptions{
			TeamToken:  "jwt-123",
			PublicKey:  "pub-123",
			DeviceName: "desired-host",
		})
		if !errors.Is(err, ErrDeviceNameUnconfirmed) || !deleted {
			t.Fatalf("expected ErrDeviceNameUnconfirmed with auto-delete; deleted=%v err=%v", deleted, err)
		}
	})
}

func TestAPIErrorNeverLeaksResponseBody(t *testing.T) {
	const echoedSecret = "ECHOED_CREDENTIAL_SECRET_999888"

	t.Run("JSON error exposes only status and integer error codes", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errors":[{"code":10000,"message":"bad token ` + echoedSecret + `"}]}`))
		}))
		defer srv.Close()

		cli := newTestClient(srv, profile.Default())
		_, err := cli.RegisterWireGuard(context.Background(), RegisterOptions{
			TeamToken: echoedSecret,
			PublicKey: "pub-123",
		})
		if err == nil {
			t.Fatal("expected HTTP 401 error")
		}
		if !strings.Contains(err.Error(), "HTTP 401") || !strings.Contains(err.Error(), "10000") {
			t.Fatalf("expected HTTP 401 and error code 10000, got: %v", err)
		}
		if strings.Contains(err.Error(), echoedSecret) {
			t.Fatalf("APIError leaked echoed secret from response body: %v", err)
		}
	})

	t.Run("plain text error page never leaks echoed credential", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("Upstream rejected header Cf-Access-Jwt-Assertion: " + echoedSecret))
		}))
		defer srv.Close()

		cli := newTestClient(srv, profile.Default())
		_, err := cli.RegisterWireGuard(context.Background(), RegisterOptions{
			TeamToken: echoedSecret,
			PublicKey: "pub-123",
		})
		if err == nil || !strings.Contains(err.Error(), "HTTP 502") {
			t.Fatalf("expected HTTP 502 error, got: %v", err)
		}
		if strings.Contains(err.Error(), echoedSecret) {
			t.Fatalf("APIError leaked echoed secret from plain text body: %v", err)
		}
	})
}

func TestGetRedirectChainSharesTotalTimeoutBudget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(60 * time.Millisecond)
		switch r.URL.Path {
		case "/v0/reg/dev-slow":
			http.Redirect(w, r, "/v0/reg/dev-slow-hop2", http.StatusFound)
		case "/v0/reg/dev-slow-hop2":
			http.Redirect(w, r, "/v0/reg/dev-slow-hop3", http.StatusFound)
		default:
			_ = json.NewEncoder(w).Encode(RegistrationResponse{ID: "dev-slow"})
		}
	}))
	defer srv.Close()

	httpCli := srv.Client()
	httpCli.Timeout = 100 * time.Millisecond
	cli := NewClient(srv.URL, profile.Default(), httpCli)
	cli.AllowInsecureHTTP = true

	// Total 3 hops * 60ms = 180ms > 100ms shared budget (each hop alone is < 100ms).
	_, err := cli.getDevice(context.Background(), "dev-slow", "acct-1", "tok-1")
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected shared redirect timeout error, got: %v", err)
	}
}

func TestAccountFallbackPreservesSecondaryError(t *testing.T) {
	t.Run("GET primary 404 + fallback 403 preserves 403 and fallback note", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v0/reg/dev-fb":
				w.WriteHeader(http.StatusNotFound)
			case "/v0/accounts/acct-fb/reg/dev-fb":
				w.WriteHeader(http.StatusForbidden)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		cli := newTestClient(srv, profile.Default())
		_, err := cli.getDevice(context.Background(), "dev-fb", "acct-fb", "tok-fb")
		if err == nil {
			t.Fatal("expected fallback error")
		}
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden {
			t.Fatalf("expected wrapped HTTP 403 APIError, got %v", err)
		}
		if !strings.Contains(err.Error(), "404") || !strings.Contains(err.Error(), "fallback") {
			t.Fatalf("expected error to mention primary 404 fallback context, got %v", err)
		}
	})

	t.Run("PATCH primary 404 + fallback 500 preserves 500 and fallback note", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v0/reg/dev-fb":
				w.WriteHeader(http.StatusNotFound)
			case "/v0/accounts/acct-fb/reg/dev-fb":
				w.WriteHeader(http.StatusInternalServerError)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		cli := newTestClient(srv, profile.Default())
		_, err := cli.patchDeviceName(context.Background(), "dev-fb", "acct-fb", "tok-fb", "new-name", "pub")
		if err == nil {
			t.Fatal("expected fallback error")
		}
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusInternalServerError {
			t.Fatalf("expected wrapped HTTP 500 APIError, got %v", err)
		}
		if !strings.Contains(err.Error(), "404") || !strings.Contains(err.Error(), "fallback") {
			t.Fatalf("expected error to mention primary 404 fallback context, got %v", err)
		}
	})

	t.Run("DELETE primary 404 + fallback 503 preserves 503 and fallback note", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v0/reg/dev-fb":
				w.WriteHeader(http.StatusNotFound)
			case "/v0/accounts/acct-fb/reg/dev-fb":
				w.WriteHeader(http.StatusServiceUnavailable)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		cli := newTestClient(srv, profile.Default())
		err := cli.DeleteDevice(context.Background(), "dev-fb", "acct-fb", "tok-fb")
		if err == nil {
			t.Fatal("expected fallback error")
		}
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("expected wrapped HTTP 503 APIError, got %v", err)
		}
		if !strings.Contains(err.Error(), "404") || !strings.Contains(err.Error(), "fallback") {
			t.Fatalf("expected error to mention primary 404 fallback context, got %v", err)
		}
	})
}

func TestRegisterWireGuardUnwrapsV4ResultEnvelope(t *testing.T) {
	t.Run("enveloped result succeeds and extracts all fields", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":  true,
				"errors":   []any{},
				"messages": []any{},
				"result": RegistrationResponse{
					ID:         "dev-v4-env-1",
					Token:      "tok-v4-env-1",
					Name:       "Shadowrocket",
					TunnelType: "wireguard",
					Account:    AccountInfo{ID: "acct-zt", AccountType: "team", Organization: "acme"},
					Policy:     PolicyInfo{TunnelProtocol: "wireguard"},
					Config: TunnelConfig{
						ClientID: "Ki9p",
						Interface: InterfaceInfo{
							Addresses: InterfaceAddress{V4: "172.16.0.2", V6: "2606:4700:110::2"},
						},
						Peers: []PeerInfo{{
							PublicKey: DefaultPeerPublicKey,
							Endpoint:  EndpointInfo{Host: "engage.cloudflareclient.com:2408"},
						}},
					},
				},
			})
		}))
		defer srv.Close()

		cli := newTestClient(srv, profile.Default())
		resp, err := cli.RegisterWireGuard(context.Background(), RegisterOptions{
			TeamToken:  "jwt-123",
			PublicKey:  "pub-123",
			DeviceName: "Shadowrocket",
		})
		if err != nil {
			t.Fatalf("RegisterWireGuard with v4 envelope: %v", err)
		}
		if resp.ID != "dev-v4-env-1" || resp.Name != "Shadowrocket" || resp.Config.ClientID != "Ki9p" {
			t.Fatalf("unexpected unwrapped response: %+v", resp)
		}
	})

	t.Run("enveloped success=false returns sanitized APIError", func(t *testing.T) {
		const secret = "ENVELOPE_SECRET_DO_NOT_LEAK"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": false,
				"errors":  []map[string]any{{"code": 2001, "message": "failed for " + secret}},
			})
		}))
		defer srv.Close()

		cli := newTestClient(srv, profile.Default())
		_, err := cli.RegisterWireGuard(context.Background(), RegisterOptions{
			TeamToken: secret,
			PublicKey: "pub-123",
		})
		if err == nil || !strings.Contains(err.Error(), "2001") {
			t.Fatalf("expected APIError with code 2001, got %v", err)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaked secret from envelope: %v", err)
		}
	})

	t.Run("DELETE HTTP 200 with success=false returns sanitized APIError", func(t *testing.T) {
		const secret = "DELETE_ENVELOPE_SECRET_DO_NOT_LEAK"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": false,
				"errors":  []map[string]any{{"code": 2001, "message": "cannot delete " + secret}},
			})
		}))
		defer srv.Close()

		cli := newTestClient(srv, profile.Default())
		err := cli.DeleteDevice(context.Background(), "dev-del-fail", "acct-1", "tok-1")
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusOK {
			t.Fatalf("expected APIError for DELETE HTTP 200 success=false, got %v", err)
		}
		if !strings.Contains(err.Error(), "2001") {
			t.Fatalf("expected error code 2001, got %v", err)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("DELETE APIError leaked secret: %v", err)
		}
	})

	t.Run("DELETE HTTP 204 empty body and HTTP 200 success=true both succeed", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v0/reg/dev-204":
				w.WriteHeader(http.StatusNoContent)
			case "/v0/reg/dev-200":
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"success":true,"result":null,"errors":[]}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		cli := newTestClient(srv, profile.Default())
		if err := cli.DeleteDevice(context.Background(), "dev-204", "acct-1", "tok-1"); err != nil {
			t.Fatalf("DELETE 204 failed: %v", err)
		}
		if err := cli.DeleteDevice(context.Background(), "dev-200", "acct-1", "tok-1"); err != nil {
			t.Fatalf("DELETE 200 success=true failed: %v", err)
		}
	})

	t.Run("DELETE HTTP 200 with truncated or malformed JSON fails closed without echoing body", func(t *testing.T) {
		const secret = "TRUNCATED_BODY_SECRET_444"
		for name, body := range map[string]string{
			"truncated json": `{"success":false,"message":"` + secret,
			"non-json html":  `<html>proxy error ` + secret + `</html>`,
		} {
			t.Run(name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(body))
				}))
				defer srv.Close()

				cli := newTestClient(srv, profile.Default())
				err := cli.DeleteDevice(context.Background(), "dev-trunc", "acct-1", "tok-1")
				if err == nil || !strings.Contains(err.Error(), "invalid JSON response body") {
					t.Fatalf("expected invalid JSON error for %s, got %v", name, err)
				}
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("DELETE malformed JSON error leaked body secret: %v", err)
				}
			})
		}
	})
}
