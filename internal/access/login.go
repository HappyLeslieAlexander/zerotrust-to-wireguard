package access

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

const (
	// OTPConnectorID is Cloudflare Access's fixed connector UUID for One-time PIN (email OTP).
	OTPConnectorID = "00000000-0000-0000-0000-000000000000"

	// BrowserUA is used for the HTML-based Cloudflare Access web login flow.
	BrowserUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

	maxRedirects = 10
)

var (
	jwtRe       = regexp.MustCompile(`[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}`)
	dnsLabelRe  = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	formBlockRe = regexp.MustCompile(`(?is)<form\b[^>]*>.*?</form>`)
	formTagRe   = regexp.MustCompile(`(?is)<form\b[^>]*>`)
	inputTagRe  = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	attrRe      = regexp.MustCompile(`(?is)([a-zA-Z0-9_:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+))`)
	rateLimitRe = regexp.MustCompile(`(?i)too many|try again later|an error occurred`)
)

// TokenClaims contains the relevant fields decoded from a Cloudflare Access WARP enrollment JWT.
type TokenClaims struct {
	Type   string `json:"type"`
	Warp   bool   `json:"warp"`
	Email  string `json:"email"`
	Issuer string `json:"iss"`
	Exp    int64  `json:"exp"`
}

// CleanToken extracts a raw JWT from direct input, "?token=...", "token=...",
// or a full callback URL like "com.cloudflare.warp://org.cloudflareaccess.com/auth?token=...".
func CleanToken(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, `"'`)

	if u, err := url.Parse(s); err == nil && u.RawQuery != "" {
		if t := strings.TrimSpace(u.Query().Get("token")); t != "" {
			return t
		}
	}
	for _, prefix := range []string{"?token=", "token="} {
		if strings.HasPrefix(s, prefix) {
			s = strings.TrimPrefix(s, prefix)
			if idx := strings.IndexByte(s, '&'); idx >= 0 {
				s = s[:idx]
			}
			return strings.TrimSpace(s)
		}
	}
	if match := jwtRe.FindString(s); match != "" {
		return match
	}
	return s
}

// ParseJWTClaims decodes the payload of a 3-segment JWT without verifying its signature.
func ParseJWTClaims(token string) (TokenClaims, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return TokenClaims{}, errors.New("token is not a 3-part JWT")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(parts[1])
		if err != nil {
			return TokenClaims{}, fmt.Errorf("decode JWT payload: %w", err)
		}
	}
	var claims TokenClaims
	if err := json.Unmarshal(raw, &claims); err != nil {
		return TokenClaims{}, fmt.Errorf("parse JWT claims JSON: %w", err)
	}
	return claims, nil
}

// ValidateEnrollmentJWT checks local JWT payload format, issuer, and expiry without verifying
// the cryptographic signature. If expectedOrg is non-empty, it also confirms the issuer host
// matches <expectedOrg>.cloudflareaccess.com.
func ValidateEnrollmentJWT(token, expectedOrg string, now time.Time) (TokenClaims, error) {
	claims, err := ParseJWTClaims(token)
	if err != nil {
		return TokenClaims{}, err
	}
	if claims.Type != "app" || !claims.Warp {
		return claims, fmt.Errorf("JWT is not a WARP enrollment token (type=%q, warp=%v)", claims.Type, claims.Warp)
	}

	issURL, err := url.Parse(strings.TrimSpace(claims.Issuer))
	if err != nil || !strings.EqualFold(issURL.Scheme, "https") || issURL.User != nil || issURL.Port() != "" {
		return claims, fmt.Errorf("unexpected JWT issuer %q (expected https://<org>.cloudflareaccess.com)", claims.Issuer)
	}
	issHost := strings.ToLower(issURL.Hostname())
	if !strings.HasSuffix(issHost, ".cloudflareaccess.com") {
		return claims, fmt.Errorf("unexpected JWT issuer %q (expected *.cloudflareaccess.com)", claims.Issuer)
	}
	issLabel := strings.TrimSuffix(issHost, ".cloudflareaccess.com")
	if !dnsLabelRe.MatchString(issLabel) {
		return claims, fmt.Errorf("unexpected JWT issuer organization %q", claims.Issuer)
	}

	if strings.TrimSpace(expectedOrg) != "" {
		normOrg, err := ValidateOrgName(expectedOrg)
		if err != nil {
			return claims, fmt.Errorf("invalid expected organization: %w", err)
		}
		wantHost := strings.ToLower(normOrg) + ".cloudflareaccess.com"
		if issHost != wantHost {
			return claims, fmt.Errorf("JWT issuer host %q does not match expected organization %q (%q)", issHost, normOrg, wantHost)
		}
	}

	if claims.Exp <= now.Unix() {
		return claims, fmt.Errorf("team token expired at %s (Cloudflare team tokens only last ~60 seconds)",
			time.Unix(claims.Exp, 0).Local().Format(time.RFC3339))
	}
	return claims, nil
}

// ValidateOrgName extracts and strictly validates a single RFC 1123 DNS label for a
// Cloudflare Zero Trust organization. Accepts either "myteam", "myteam.cloudflareaccess.com",
// or "https://myteam.cloudflareaccess.com[/warp]". Rejects plain http://, ports, userinfo,
// fragments, multi-level hosts, and invalid DNS label characters.
func ValidateOrgName(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("organization name is required")
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == ' ' || r == '\t' {
			return "", fmt.Errorf("organization name %q contains invalid whitespace or control characters", raw)
		}
	}

	var host string
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", fmt.Errorf("invalid organization URL %q: %w", raw, err)
		}
		if !strings.EqualFold(u.Scheme, "https") {
			return "", fmt.Errorf("organization URL %q must use https://", raw)
		}
		if u.User != nil || u.Port() != "" || u.RawQuery != "" || u.Fragment != "" {
			return "", fmt.Errorf("organization URL %q must not contain credentials, port, query, or fragment", raw)
		}
		if u.Path != "" && u.Path != "/" && u.Path != "/warp" {
			return "", fmt.Errorf("unexpected path %q in organization URL %q", u.Path, raw)
		}
		host = strings.ToLower(u.Hostname())
		if !strings.HasSuffix(host, ".cloudflareaccess.com") {
			return "", fmt.Errorf("organization URL %q must end with .cloudflareaccess.com", raw)
		}
		host = strings.TrimSuffix(host, ".cloudflareaccess.com")
	} else {
		if strings.ContainsAny(s, "/?#@:") {
			return "", fmt.Errorf("invalid organization name %q: must be a single DNS label or https://<org>.cloudflareaccess.com", raw)
		}
		lower := strings.ToLower(s)
		if strings.HasSuffix(lower, ".cloudflareaccess.com") {
			host = strings.TrimSuffix(lower, ".cloudflareaccess.com")
		} else {
			host = lower
		}
	}

	if !dnsLabelRe.MatchString(host) {
		return "", fmt.Errorf("invalid organization name %q: must be a single valid DNS label (letters, digits, hyphens; 1-63 chars)", raw)
	}
	return host, nil
}

// NormalizeOrg returns the validated single-label organization name, or empty string if invalid.
func NormalizeOrg(raw string) string {
	org, err := ValidateOrgName(raw)
	if err != nil {
		return ""
	}
	return org
}

// WarpLoginURL returns the official Cloudflare Access WARP enrollment URL for an organization.
func WarpLoginURL(org string) (string, error) {
	clean, err := ValidateOrgName(org)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("https://%s.cloudflareaccess.com/warp", clean), nil
}

// OTPSession drives the local Cloudflare Access email One-time PIN (OTP) login flow.
type OTPSession struct {
	Org        string
	BaseURL    string
	HTTPClient *http.Client
	Jar        *cookiejar.Jar
	Now        func() time.Time

	// AllowInsecureHTTP permits http:// BaseURL in local httptest unit tests only.
	AllowInsecureHTTP bool

	emailAction string
	kid         string
	codeAction  string
	codeFields  map[string]string
}

// NewOTPSession initializes an OTP login session for the given Zero Trust organization.
// If baseTransport is nil, http.DefaultTransport is used.
func NewOTPSession(org string, baseTransport http.RoundTripper) (*OTPSession, error) {
	cleanOrg, err := ValidateOrgName(org)
	if err != nil {
		return nil, err
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("init cookie jar: %w", err)
	}
	sess := &OTPSession{
		Org:     cleanOrg,
		BaseURL: fmt.Sprintf("https://%s.cloudflareaccess.com", cleanOrg),
		Jar:     jar,
		Now:     time.Now,
	}
	sess.HTTPClient = &http.Client{
		Jar:       jar,
		Timeout:   30 * time.Second,
		Transport: baseTransport,
		// Disable net/http automatic redirect following so Go never parses and formats raw
		// untrusted Location headers (which may contain tokens) into error strings before our
		// own validation runs. Redirects are handled explicitly in doRequest.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return sess, nil
}

func (s *OTPSession) allowedBaseURL() (*url.URL, error) {
	base, err := url.Parse(strings.TrimSpace(s.BaseURL))
	if err != nil || base.Host == "" {
		return nil, fmt.Errorf("invalid session base URL %q", s.BaseURL)
	}
	scheme := strings.ToLower(base.Scheme)
	if scheme != "https" && !(s.AllowInsecureHTTP && scheme == "http") {
		return nil, fmt.Errorf("session base URL %q must use https://", s.BaseURL)
	}
	return base, nil
}

func (s *OTPSession) validateTargetURL(target *url.URL) error {
	base, err := s.allowedBaseURL()
	if err != nil {
		return err
	}
	if target == nil || target.Host == "" {
		return errors.New("target URL is missing host")
	}
	targetScheme := strings.ToLower(target.Scheme)
	if targetScheme != "https" && !(s.AllowInsecureHTTP && targetScheme == "http") {
		return fmt.Errorf("refusing non-HTTPS URL scheme %q", target.Scheme)
	}
	if !strings.EqualFold(target.Scheme, base.Scheme) {
		return fmt.Errorf("refusing scheme change from %q to %q", base.Scheme, target.Scheme)
	}
	if !strings.EqualFold(target.Host, base.Host) {
		return fmt.Errorf("refusing cross-origin target host %q (allowed: %q)", target.Host, base.Host)
	}
	return nil
}

// Start opens /warp, follows same-origin redirects to Cloudflare Access's login page,
// and captures the initial form action URL and client_id (kid).
func (s *OTPSession) Start(ctx context.Context) (string, error) {
	base, err := s.allowedBaseURL()
	if err != nil {
		return "", err
	}
	startURL := strings.TrimRight(base.String(), "/") + "/warp"
	finalURL, body, status, err := s.doRequest(ctx, http.MethodGet, startURL, nil)
	if err != nil {
		return "", fmt.Errorf("open login page: %w", err)
	}
	if status >= 400 {
		return "", fmt.Errorf("login page returned HTTP %d (verify organization name and One-time PIN setting)", status)
	}

	if parsed, err := url.Parse(finalURL); err == nil {
		s.kid = parsed.Query().Get("kid")
	}

	action, ok := extractFirstFormAction(body)
	if !ok {
		return "", errors.New("failed to parse login form action from Cloudflare Access page")
	}
	resolved, err := s.resolveAndValidateFormAction(finalURL, action)
	if err != nil {
		return "", fmt.Errorf("invalid login form action: %w", err)
	}
	s.emailAction = resolved
	return finalURL, nil
}

// SubmitEmail sends the email address to trigger Cloudflare's One-time PIN email
// and parses the returned verification code callback form.
func (s *OTPSession) SubmitEmail(ctx context.Context, email string) error {
	if s.emailAction == "" {
		return errors.New("OTPSession.Start must be called before SubmitEmail")
	}
	form := url.Values{}
	form.Set("client_id", s.kid)
	form.Set("connector_id", OTPConnectorID)
	form.Set("connector_type", "OTP")
	form.Set("redirect_url", "/warp")
	form.Set("email", strings.TrimSpace(email))

	finalURL, body, status, err := s.doRequest(ctx, http.MethodPost, s.emailAction, form)
	if err != nil {
		return fmt.Errorf("submit email: %w", err)
	}
	if status == http.StatusTooManyRequests {
		return errors.New("Cloudflare rate-limited OTP email delivery (HTTP 429); please wait and retry later")
	}
	if status >= 400 {
		return fmt.Errorf("email submission returned HTTP %d", status)
	}
	if rateLimitRe.MatchString(body) && !hasCodeForm(body) {
		return errors.New("Cloudflare returned a rate-limit or error page while sending the OTP code")
	}

	action, fields, ok := parseCodeForm(body)
	if !ok {
		return errors.New("OTP request succeeded, but the verification code form could not be parsed (ensure One-time PIN is enabled)")
	}
	resolved, err := s.resolveAndValidateFormAction(finalURL, action)
	if err != nil {
		return fmt.Errorf("invalid verification callback URL: %w", err)
	}
	s.codeAction = resolved
	s.codeFields = fields
	return nil
}

// SubmitCode submits the emailed OTP verification code and extracts the resulting WARP enrollment JWT.
func (s *OTPSession) SubmitCode(ctx context.Context, code string) (string, TokenClaims, error) {
	if s.codeAction == "" {
		return "", TokenClaims{}, errors.New("OTPSession.SubmitEmail must succeed before SubmitCode")
	}
	form := url.Values{}
	for k, v := range s.codeFields {
		form.Set(k, v)
	}
	form.Set("code", strings.TrimSpace(code))

	finalURL, body, status, err := s.doRequest(ctx, http.MethodPost, s.codeAction, form)
	if err != nil {
		return "", TokenClaims{}, fmt.Errorf("submit verification code: %w", err)
	}
	if status >= 400 {
		return "", TokenClaims{}, fmt.Errorf("verification code submission returned HTTP %d", status)
	}

	head := body
	if len(head) > 3000 {
		head = head[:3000]
	}
	if strings.Contains(finalURL, "/cdn-cgi/access/login") || strings.Contains(head, "<title>Sign in") {
		return "", TokenClaims{}, errors.New("verification failed (code may be wrong, expired, or already used)")
	}

	now := s.Now
	if now == nil {
		now = time.Now
	}
	tok, claims, ok := s.findEnrollmentToken(finalURL, body, now())
	if !ok {
		return "", TokenClaims{}, errors.New("login completed, but no valid WARP enrollment JWT for this organization was found in cookies, URL, or page")
	}
	return tok, claims, nil
}

func (s *OTPSession) findEnrollmentToken(finalURL, body string, now time.Time) (string, TokenClaims, bool) {
	seen := make(map[string]struct{})
	candidates := make([]string, 0, 16)
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || strings.Count(v, ".") != 2 {
			return
		}
		if _, exists := seen[v]; exists {
			return
		}
		seen[v] = struct{}{}
		candidates = append(candidates, v)
	}

	if s.Jar != nil {
		for _, rawURL := range []string{finalURL, strings.TrimRight(s.BaseURL, "/") + "/warp", strings.TrimRight(s.BaseURL, "/") + "/"} {
			if u, err := url.Parse(rawURL); err == nil {
				for _, c := range s.Jar.Cookies(u) {
					add(c.Value)
				}
			}
		}
	}
	if u, err := url.Parse(finalURL); err == nil {
		for _, vals := range u.Query() {
			for _, v := range vals {
				add(v)
			}
		}
	}
	for _, m := range jwtRe.FindAllString(body, -1) {
		add(m)
	}

	for _, cand := range candidates {
		if claims, err := ValidateEnrollmentJWT(cand, s.Org, now); err == nil {
			return cand, claims, true
		}
	}
	return "", TokenClaims{}, false
}

func sanitizeOrigin(u *url.URL) string {
	if u == nil {
		return "<unknown>"
	}
	if u.Host == "" {
		return "<missing-host>"
	}
	if u.Scheme == "" {
		return u.Host
	}
	return strings.ToLower(u.Scheme) + "://" + u.Host
}

func classifyTransportError(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "request canceled"
	case errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err):
		return "request timed out"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "request timed out"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "DNS lookup failed"
	}
	var unknownAuth x509.UnknownAuthorityError
	var certInvalid x509.CertificateInvalidError
	var hostErr x509.HostnameError
	if errors.As(err, &unknownAuth) || errors.As(err, &certInvalid) || errors.As(err, &hostErr) {
		return "TLS certificate verification failed"
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return "network connection failed"
	}
	return "HTTP transport or redirect error"
}

func sanitizeHTTPError(method string, target *url.URL, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s %s: %s", method, sanitizeOrigin(target), classifyTransportError(err))
}

func isRedirectStatus(code int) bool {
	switch code {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func (s *OTPSession) resolveAndValidateFormAction(pageURLStr, rawAction string) (string, error) {
	pageURL, err := url.Parse(pageURLStr)
	if err != nil {
		return "", errors.New("failed to parse response page URL")
	}
	ref, err := url.Parse(strings.TrimSpace(rawAction))
	if err != nil {
		return "", errors.New("failed to parse form action URL")
	}
	resolved := pageURL.ResolveReference(ref)
	if err := s.validateTargetURL(resolved); err != nil {
		return "", err
	}
	return resolved.String(), nil
}

func (s *OTPSession) doRequest(ctx context.Context, method, targetURL string, form url.Values) (string, string, int, error) {
	curURL, err := url.Parse(targetURL)
	if err != nil {
		return "", "", 0, errors.New("invalid request target URL")
	}
	if err := s.validateTargetURL(curURL); err != nil {
		return "", "", 0, err
	}

	// Enforce a single shared timeout budget across the entire redirect chain
	// while inheriting any earlier caller deadline on ctx.
	timeout := s.HTTPClient.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	chainCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Copy client and force ErrUseLastResponse even if a caller replaced s.HTTPClient.
	httpClient := *s.HTTPClient
	httpClient.Timeout = 0
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	curMethod := method
	var encodedForm string
	if form != nil {
		encodedForm = form.Encode()
	}

	for hop := 0; ; hop++ {
		var body io.Reader
		if encodedForm != "" && curMethod == http.MethodPost {
			body = strings.NewReader(encodedForm)
		}
		req, err := http.NewRequestWithContext(chainCtx, curMethod, curURL.String(), body)
		if err != nil {
			return "", "", 0, fmt.Errorf("build %s request for %s: invalid request", curMethod, sanitizeOrigin(curURL))
		}
		req.Header.Set("User-Agent", BrowserUA)
		if body != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}

		resp, err := httpClient.Do(req)
		if err != nil {
			return "", "", 0, sanitizeHTTPError(curMethod, curURL, err)
		}

		if isRedirectStatus(resp.StatusCode) {
			loc := resp.Header.Get("Location")
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			_ = resp.Body.Close()

			if loc == "" {
				return "", "", resp.StatusCode, fmt.Errorf("%s %s: redirect missing Location header", curMethod, sanitizeOrigin(curURL))
			}
			if hop >= maxRedirects {
				return "", "", resp.StatusCode, fmt.Errorf("%s %s: stopped after too many redirects", curMethod, sanitizeOrigin(curURL))
			}
			// Never include raw loc in error output because callback redirects may contain tokens.
			ref, parseErr := url.Parse(strings.TrimSpace(loc))
			if parseErr != nil {
				return "", "", resp.StatusCode, fmt.Errorf("%s %s: blocked redirect with malformed Location header", curMethod, sanitizeOrigin(curURL))
			}
			nextURL := curURL.ResolveReference(ref)
			if err := s.validateTargetURL(nextURL); err != nil {
				return "", "", resp.StatusCode, fmt.Errorf("%s %s: blocked redirect to untrusted target %s: %w",
					curMethod, sanitizeOrigin(curURL), sanitizeOrigin(nextURL), err)
			}

			curURL = nextURL
			if resp.StatusCode == http.StatusSeeOther ||
				((resp.StatusCode == http.StatusMovedPermanently || resp.StatusCode == http.StatusFound) && curMethod == http.MethodPost) {
				curMethod = http.MethodGet
				encodedForm = ""
			}
			continue
		}

		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			return "", "", resp.StatusCode, fmt.Errorf("read response from %s: %s", sanitizeOrigin(curURL), classifyTransportError(readErr))
		}
		return curURL.String(), string(raw), resp.StatusCode, nil
	}
}

func extractAttrs(tag string) map[string]string {
	attrs := make(map[string]string)
	for _, m := range attrRe.FindAllStringSubmatch(tag, -1) {
		key := strings.ToLower(m[1])
		val := m[2]
		if val == "" && m[3] != "" {
			val = m[3]
		}
		if val == "" && m[4] != "" {
			val = m[4]
		}
		attrs[key] = html.UnescapeString(val)
	}
	return attrs
}

func extractFirstFormAction(body string) (string, bool) {
	for _, tag := range formTagRe.FindAllString(body, -1) {
		attrs := extractAttrs(tag)
		if act := strings.TrimSpace(attrs["action"]); act != "" {
			return act, true
		}
	}
	return "", false
}

func hasCodeForm(body string) bool {
	_, _, ok := parseCodeForm(body)
	return ok
}

func parseCodeForm(body string) (string, map[string]string, bool) {
	for _, block := range formBlockRe.FindAllString(body, -1) {
		inputs := inputTagRe.FindAllString(block, -1)
		isCodeForm := false
		fields := make(map[string]string)
		for _, inp := range inputs {
			attrs := extractAttrs(inp)
			name := attrs["name"]
			id := attrs["id"]
			if name == "code" || id == "code" {
				isCodeForm = true
				continue
			}
			if name != "" {
				fields[name] = attrs["value"]
			}
		}
		if !isCodeForm {
			continue
		}
		openTag := formTagRe.FindString(block)
		action := strings.TrimSpace(extractAttrs(openTag)["action"])
		if action != "" {
			return action, fields, true
		}
	}
	return "", nil, false
}
