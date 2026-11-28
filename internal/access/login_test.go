package access

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func makeTestJWT(claims map[string]any) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	raw, _ := json.Marshal(claims)
	pl := base64.RawURLEncoding.EncodeToString(raw)
	sig := base64.RawURLEncoding.EncodeToString([]byte("dummy-signature-bytes-1234567890"))
	return hdr + "." + pl + "." + sig
}

func TestCleanTokenAndValidation(t *testing.T) {
	now := time.Unix(1800000000, 0)
	validJWT := makeTestJWT(map[string]any{
		"type":  "app",
		"warp":  true,
		"email": "alice@example.com",
		"iss":   "https://acme.cloudflareaccess.com",
		"exp":   now.Add(60 * time.Second).Unix(),
	})

	inputs := []string{
		validJWT,
		"token=" + validJWT,
		"?token=" + validJWT,
		"com.cloudflare.warp://acme.cloudflareaccess.com/auth?token=" + validJWT,
		`"` + validJWT + `"`,
		"prefix text " + validJWT + " suffix",
	}
	for _, in := range inputs {
		got := CleanToken(in)
		if got != validJWT {
			t.Errorf("CleanToken(%q) = %q, want %q", in, got, validJWT)
		}
		claims, err := ValidateEnrollmentJWT(got, "acme", now)
		if err != nil {
			t.Errorf("ValidateEnrollmentJWT failed for %q: %v", in, err)
		}
		if claims.Email != "alice@example.com" {
			t.Errorf("claims.Email = %q, want alice@example.com", claims.Email)
		}
	}

	// Expected org mismatch must fail
	if _, err := ValidateEnrollmentJWT(validJWT, "otherorg", now); err == nil {
		t.Errorf("expected JWT with issuer acme to fail when expectedOrg is otherorg")
	}

	// Expired token
	expiredJWT := makeTestJWT(map[string]any{
		"type": "app",
		"warp": true,
		"iss":  "https://acme.cloudflareaccess.com",
		"exp":  now.Add(-5 * time.Second).Unix(),
	})
	if _, err := ValidateEnrollmentJWT(expiredJWT, "", now); err == nil {
		t.Errorf("expected expired JWT to fail validation")
	}

	// Non-warp token
	nonWarpJWT := makeTestJWT(map[string]any{
		"type": "app",
		"warp": false,
		"iss":  "https://acme.cloudflareaccess.com",
		"exp":  now.Add(60 * time.Second).Unix(),
	})
	if _, err := ValidateEnrollmentJWT(nonWarpJWT, "", now); err == nil {
		t.Errorf("expected non-warp JWT to fail validation")
	}

	// Wrong issuer / non-HTTPS issuer / issuer with path, query, fragment, or control chars
	const issSecret = "ISSUER_QUERY_SECRET_42"
	for _, badIss := range []string{
		"https://evil.example.com",
		"http://acme.cloudflareaccess.com",
		"https://a.b.cloudflareaccess.com",
		"https://acme.cloudflareaccess.com/warp",
		"https://acme.cloudflareaccess.com?token=" + issSecret,
		"https://acme.cloudflareaccess.com#frag-" + issSecret,
		"https://acme.cloudflareaccess.com\nforged",
	} {
		jwt := makeTestJWT(map[string]any{
			"type": "app",
			"warp": true,
			"iss":  badIss,
			"exp":  now.Add(60 * time.Second).Unix(),
		})
		_, err := ValidateEnrollmentJWT(jwt, "", now)
		if err == nil {
			t.Errorf("expected bad issuer %q to fail validation", badIss)
		} else if strings.Contains(err.Error(), issSecret) {
			t.Errorf("ValidateEnrollmentJWT leaked issuer secret in error: %v", err)
		}
	}
}

func TestValidateOrgName(t *testing.T) {
	valid := map[string]string{
		"myteam":                                   "myteam",
		"My-Team-01":                               "my-team-01",
		"myteam.cloudflareaccess.com":              "myteam",
		"https://myteam.cloudflareaccess.com":      "myteam",
		"https://myteam.cloudflareaccess.com/warp": "myteam",
	}
	for in, want := range valid {
		got, err := ValidateOrgName(in)
		if err != nil || got != want {
			t.Errorf("ValidateOrgName(%q) = (%q, %v), want (%q, nil)", in, got, err, want)
		}
	}

	invalid := []string{
		"",
		"-leading",
		"trailing-",
		"a.b",
		"a.b.cloudflareaccess.com",
		"evil.com#",
		"http://myteam.cloudflareaccess.com",
		"https://user@myteam.cloudflareaccess.com/warp",
		"https://myteam.cloudflareaccess.com:8443/warp",
		"https://evil.example.com/warp",
		"myteam/extra",
		"myteam\nnewline",
	}
	for _, in := range invalid {
		if got, err := ValidateOrgName(in); err == nil {
			t.Errorf("ValidateOrgName(%q) unexpectedly succeeded with %q", in, got)
		}
	}

	// Verify credential/token payloads in invalid org URLs are never echoed in error text.
	const orgSecret = "SECRET_ORG_CRED_9988"
	for _, secretInput := range []string{
		"https://user:" + orgSecret + "@myteam.cloudflareaccess.com/warp",
		"https://myteam.cloudflareaccess.com/warp?token=" + orgSecret,
		"https://myteam.cloudflareaccess.com:badport/" + orgSecret,
		"myteam/" + orgSecret,
	} {
		_, err := ValidateOrgName(secretInput)
		if err == nil {
			t.Fatalf("expected error for %q", secretInput)
		}
		if strings.Contains(err.Error(), orgSecret) {
			t.Fatalf("ValidateOrgName leaked secret in error: %v", err)
		}
	}
}

func TestOTPSessionEndToEndWithRelativeFormPath(t *testing.T) {
	now := time.Unix(1800000000, 0)
	expectedJWT := makeTestJWT(map[string]any{
		"type":  "app",
		"warp":  true,
		"email": "bob@example.com",
		"iss":   "https://demo.cloudflareaccess.com",
		"exp":   now.Add(60 * time.Second).Unix(),
	})

	var gotEmailForm, gotCodeForm map[string]string
	var emailSubmitPath, codeSubmitPath string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/warp":
			http.Redirect(w, r, "/cdn-cgi/access/login/demo?kid=kid-12345", http.StatusFound)
		case "/cdn-cgi/access/login/demo":
			// Relative form action without leading slash must resolve against /cdn-cgi/access/login/demo
			// -> /cdn-cgi/access/login/submit (NOT /submit at site root).
			fmt.Fprint(w, `<html><body><form method="POST" action="submit?step=1&amp;x=2"><input name="email"></form></body></html>`)
		case "/cdn-cgi/access/login/submit":
			emailSubmitPath = r.URL.Path
			_ = r.ParseForm()
			gotEmailForm = map[string]string{
				"client_id":      r.FormValue("client_id"),
				"connector_id":   r.FormValue("connector_id"),
				"connector_type": r.FormValue("connector_type"),
				"email":          r.FormValue("email"),
			}
			// Root-relative callback path must also work.
			fmt.Fprint(w, `<html><body><form action='/cdn-cgi/access/callback' method='POST'><input type='hidden' name='nonce' value='nonce-abc'><input id="code" name="code"></form></body></html>`)
		case "/cdn-cgi/access/callback":
			codeSubmitPath = r.URL.Path
			_ = r.ParseForm()
			gotCodeForm = map[string]string{
				"nonce": r.FormValue("nonce"),
				"code":  r.FormValue("code"),
			}
			http.SetCookie(w, &http.Cookie{Name: "CF_Authorization", Value: expectedJWT, Path: "/"})
			fmt.Fprintf(w, `<html><title>Success</title><body><a href="com.cloudflare.warp://demo.cloudflareaccess.com/auth?token=%s">Open</a></body></html>`, expectedJWT)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sess, err := NewOTPSession("demo", nil)
	if err != nil {
		t.Fatalf("NewOTPSession: %v", err)
	}
	sess.BaseURL = srv.URL
	sess.AllowInsecureHTTP = true
	sess.Now = func() time.Time { return now }

	if _, err := sess.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := sess.SubmitEmail(context.Background(), "bob@example.com"); err != nil {
		t.Fatalf("SubmitEmail: %v", err)
	}
	if emailSubmitPath != "/cdn-cgi/access/login/submit" {
		t.Fatalf("email submitted to %q, want /cdn-cgi/access/login/submit", emailSubmitPath)
	}
	if gotEmailForm["client_id"] != "kid-12345" || gotEmailForm["connector_id"] != OTPConnectorID || gotEmailForm["email"] != "bob@example.com" {
		t.Fatalf("unexpected email submission form: %+v", gotEmailForm)
	}

	tok, claims, err := sess.SubmitCode(context.Background(), "654321")
	if err != nil {
		t.Fatalf("SubmitCode: %v", err)
	}
	if codeSubmitPath != "/cdn-cgi/access/callback" {
		t.Fatalf("code submitted to %q, want /cdn-cgi/access/callback", codeSubmitPath)
	}
	if gotCodeForm["nonce"] != "nonce-abc" || gotCodeForm["code"] != "654321" {
		t.Fatalf("unexpected code submission form: %+v", gotCodeForm)
	}
	if tok != expectedJWT {
		t.Fatalf("token = %q, want %q", tok, expectedJWT)
	}
	if claims.Email != "bob@example.com" {
		t.Fatalf("claims.Email = %q, want bob@example.com", claims.Email)
	}
}

func TestOTPSessionBlocksCrossOriginRedirectAndFormAction(t *testing.T) {
	var evilHits atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer evil.Close()

	t.Run("cross-origin redirect on /warp", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, evil.URL+"/steal", http.StatusFound)
		}))
		defer srv.Close()

		sess, _ := NewOTPSession("demo", nil)
		sess.BaseURL = srv.URL
		sess.AllowInsecureHTTP = true

		if _, err := sess.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "cross-origin") {
			t.Fatalf("expected cross-origin redirect error, got %v", err)
		}
		if evilHits.Load() != 0 {
			t.Fatalf("evil server received %d requests, want 0", evilHits.Load())
		}
	})

	t.Run("cross-origin email form action", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `<form action="%s/phish-email" method="POST"><input name="email"></form>`, evil.URL)
		}))
		defer srv.Close()

		sess, _ := NewOTPSession("demo", nil)
		sess.BaseURL = srv.URL
		sess.AllowInsecureHTTP = true

		if _, err := sess.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "cross-origin") {
			t.Fatalf("expected cross-origin form action error, got %v", err)
		}
		if evilHits.Load() != 0 {
			t.Fatalf("evil server received %d requests, want 0", evilHits.Load())
		}
	})

	t.Run("cross-origin code form action", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/warp":
				fmt.Fprint(w, `<form action="/submit-email" method="POST"></form>`)
			case "/submit-email":
				fmt.Fprintf(w, `<form action="%s/phish-code" method="POST"><input name="code"></form>`, evil.URL)
			}
		}))
		defer srv.Close()

		sess, _ := NewOTPSession("demo", nil)
		sess.BaseURL = srv.URL
		sess.AllowInsecureHTTP = true

		if _, err := sess.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		if err := sess.SubmitEmail(context.Background(), "bob@example.com"); err == nil || !strings.Contains(err.Error(), "cross-origin") {
			t.Fatalf("expected cross-origin code form error, got %v", err)
		}
		if evilHits.Load() != 0 {
			t.Fatalf("evil server received %d requests, want 0", evilHits.Load())
		}
	})

	t.Run("cross-origin redirect on POST email submission", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/warp":
				fmt.Fprint(w, `<form action="/submit-email" method="POST"></form>`)
			case "/submit-email":
				http.Redirect(w, r, evil.URL+"/capture", http.StatusTemporaryRedirect)
			}
		}))
		defer srv.Close()

		sess, _ := NewOTPSession("demo", nil)
		sess.BaseURL = srv.URL
		sess.AllowInsecureHTTP = true

		if _, err := sess.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		if err := sess.SubmitEmail(context.Background(), "bob@example.com"); err == nil || !strings.Contains(err.Error(), "cross-origin") {
			t.Fatalf("expected cross-origin redirect error on POST, got %v", err)
		}
		if evilHits.Load() != 0 {
			t.Fatalf("evil server received %d requests, want 0", evilHits.Load())
		}
	})

	t.Run("cross-origin redirect with query token never leaks token in error", func(t *testing.T) {
		const secretToken = "SENSITIVE_CALLBACK_JWT_987654321"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, evil.URL+"/auth?token="+secretToken, http.StatusFound)
		}))
		defer srv.Close()

		sess, _ := NewOTPSession("demo", nil)
		sess.BaseURL = srv.URL
		sess.AllowInsecureHTTP = true

		_, err := sess.Start(context.Background())
		if err == nil || !strings.Contains(err.Error(), "cross-origin") {
			t.Fatalf("expected cross-origin redirect error, got %v", err)
		}
		if strings.Contains(err.Error(), secretToken) {
			t.Fatalf("error message leaked query token: %v", err)
		}
		if evilHits.Load() != 0 {
			t.Fatalf("evil server received %d requests, want 0", evilHits.Load())
		}
	})

	t.Run("non-HTTPS callback redirect on SubmitCode never leaks query token in error", func(t *testing.T) {
		const secretToken = "SENSITIVE_WARP_SCHEME_TOKEN_55555"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/warp":
				fmt.Fprint(w, `<form action="/submit-email" method="POST"></form>`)
			case "/submit-email":
				fmt.Fprint(w, `<form action="/callback" method="POST"><input name="code"></form>`)
			case "/callback":
				http.Redirect(w, r, "com.cloudflare.warp://demo.cloudflareaccess.com/auth?token="+secretToken, http.StatusFound)
			}
		}))
		defer srv.Close()

		sess, _ := NewOTPSession("demo", nil)
		sess.BaseURL = srv.URL
		sess.AllowInsecureHTTP = true

		if _, err := sess.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		if err := sess.SubmitEmail(context.Background(), "bob@example.com"); err != nil {
			t.Fatalf("SubmitEmail: %v", err)
		}
		_, _, err := sess.SubmitCode(context.Background(), "123456")
		if err == nil {
			t.Fatal("expected blocked non-HTTPS redirect error")
		}
		if strings.Contains(err.Error(), secretToken) {
			t.Fatalf("SubmitCode error leaked query token: %v", err)
		}
	})

	t.Run("malformed Location header with token never leaks token in error", func(t *testing.T) {
		const secretToken = "MALFORMED_LOCATION_SECRET_TOKEN_777"
		for _, badLoc := range []string{
			"https://evil.example.com:badport/auth?token=" + secretToken,
			"://broken-scheme/auth?token=" + secretToken,
		} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", badLoc)
				w.WriteHeader(http.StatusFound)
			}))
			sess, _ := NewOTPSession("demo", nil)
			sess.BaseURL = srv.URL
			sess.AllowInsecureHTTP = true

			_, err := sess.Start(context.Background())
			srv.Close()
			if err == nil || (!strings.Contains(err.Error(), "malformed Location") && !strings.Contains(err.Error(), "HTTP transport or redirect error")) {
				t.Fatalf("for %q expected sanitized redirect error, got %v", badLoc, err)
			}
			if strings.Contains(err.Error(), secretToken) {
				t.Fatalf("error leaked token from malformed Location %q: %v", badLoc, err)
			}
		}
	})
}

func TestOTPSessionRejectsPlainHTTPByDefault(t *testing.T) {
	sess, err := NewOTPSession("demo", nil)
	if err != nil {
		t.Fatalf("NewOTPSession: %v", err)
	}
	sess.BaseURL = "http://demo.cloudflareaccess.com"
	if _, err := sess.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("expected https requirement error, got %v", err)
	}
}

func TestOTPSessionRateLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/warp":
			fmt.Fprint(w, `<form action="/submit"></form>`)
		case "/submit":
			w.WriteHeader(http.StatusTooManyRequests)
		}
	}))
	defer srv.Close()

	sess, _ := NewOTPSession("demo", nil)
	sess.BaseURL = srv.URL
	sess.AllowInsecureHTTP = true
	if _, err := sess.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	err := sess.SubmitEmail(context.Background(), "bob@example.com")
	if err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("expected 429 rate-limit error, got %v", err)
	}
}

func TestOTPSessionRedirectChainSharesTotalTimeoutBudget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(60 * time.Millisecond)
		switch r.URL.Path {
		case "/warp":
			http.Redirect(w, r, "/hop-1", http.StatusFound)
		case "/hop-1":
			http.Redirect(w, r, "/hop-2", http.StatusFound)
		default:
			fmt.Fprint(w, `<form action="/submit"></form>`)
		}
	}))
	defer srv.Close()

	sess, err := NewOTPSession("demo", nil)
	if err != nil {
		t.Fatalf("NewOTPSession: %v", err)
	}
	sess.BaseURL = srv.URL
	sess.AllowInsecureHTTP = true
	sess.HTTPClient.Timeout = 100 * time.Millisecond

	// Each individual hop is 60ms (< 100ms), but 3 hops (180ms) must exceed the shared 100ms budget.
	_, err = sess.Start(context.Background())
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected shared redirect timeout error, got %v", err)
	}

	// Also verify earlier caller context deadline takes precedence over HTTPClient.Timeout.
	sess.HTTPClient.Timeout = 5 * time.Second
	callerCtx, cancel := context.WithTimeout(context.Background(), 35*time.Millisecond)
	defer cancel()
	_, err = sess.Start(callerCtx)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected caller context timeout error, got %v", err)
	}
}

func TestOTPSessionMultiFormCustomFieldNamesAndLoginPathInQuery(t *testing.T) {
	now := time.Unix(1800000000, 0)
	expectedJWT := makeTestJWT(map[string]any{
		"type":  "app",
		"warp":  true,
		"email": "bob@example.com",
		"iss":   "https://demo.cloudflareaccess.com",
		"exp":   now.Add(60 * time.Second).Unix(),
	})

	var gotEmailKeyVal, gotPinKeyVal string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/warp":
			// First form is SSO distractor; second form has the actual email input with custom name="user_email".
			fmt.Fprint(w, `<html><body>
				<form method="POST" action="/sso"><input name="provider" value="okta"></form>
				<form method="POST" action="/otp-email"><input type="hidden" name="csrf" value="c1"><input type="email" name="user_email"></form>
			</body></html>`)
		case "/otp-email":
			_ = r.ParseForm()
			gotEmailKeyVal = r.FormValue("user_email") + "|" + r.FormValue("csrf")
			// First form has id="code" WITHOUT name (not submittable); second form has id="code" name="pin".
			fmt.Fprint(w, `<html><body>
				<form method="POST" action="/wrong-cb"><input id="code"></form>
				<form method="POST" action="/real-cb"><input type="hidden" name="nonce" value="n9"><input id="code" name="pin"></form>
			</body></html>`)
		case "/real-cb":
			_ = r.ParseForm()
			gotPinKeyVal = r.FormValue("pin") + "|" + r.FormValue("nonce")
			// Redirect to a success path whose QUERY contains "/cdn-cgi/access/login" (must NOT false-positive as login failure!).
			http.Redirect(w, r, "/warp/done?from=/cdn-cgi/access/login", http.StatusFound)
		case "/warp/done":
			fmt.Fprintf(w, `<html><title>Success</title><body><a href="com.cloudflare.warp://demo.cloudflareaccess.com/auth?token=%s">Open</a></body></html>`, expectedJWT)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sess, err := NewOTPSession("demo", nil)
	if err != nil {
		t.Fatalf("NewOTPSession: %v", err)
	}
	sess.BaseURL = srv.URL
	sess.AllowInsecureHTTP = true
	sess.Now = func() time.Time { return now }

	if _, err := sess.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := sess.SubmitEmail(context.Background(), "bob@example.com"); err != nil {
		t.Fatalf("SubmitEmail: %v", err)
	}
	if gotEmailKeyVal != "bob@example.com|c1" {
		t.Fatalf("unexpected email form payload: %q", gotEmailKeyVal)
	}
	tok, _, err := sess.SubmitCode(context.Background(), "777888")
	if err != nil {
		t.Fatalf("SubmitCode failed despite valid success path with login substring in query: %v", err)
	}
	if gotPinKeyVal != "777888|n9" {
		t.Fatalf("unexpected code form payload: %q", gotPinKeyVal)
	}
	if tok != expectedJWT {
		t.Fatalf("token mismatch")
	}
}

func TestOTPSessionRejectsOversizedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(strings.Repeat("A", maxResponseBytes+10)))
	}))
	defer srv.Close()

	sess, _ := NewOTPSession("demo", nil)
	sess.BaseURL = srv.URL
	sess.AllowInsecureHTTP = true

	_, err := sess.Start(context.Background())
	if err == nil || !strings.Contains(err.Error(), "exceeded maximum allowed size") {
		t.Fatalf("expected oversized response error, got %v", err)
	}
}
