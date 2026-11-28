package warp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/HappyLeslieAlexander/zerotrust-to-wireguard/internal/profile"
)

const (
	DefaultAPIBase       = "https://api.cloudflareclient.com"
	DefaultPeerPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
	// DefaultEndpoint uses Cloudflare Zero Trust WireGuard ingress (162.159.193.0/24)
	// rather than engage.cloudflareclient.com, which resolves to consumer WARP (162.159.192.1).
	DefaultEndpoint = "162.159.193.1:2408"

	maxAPIResponseBytes = 4 << 20
	defaultRetryDelay   = 10 * time.Second
)

// Client communicates with the Cloudflare WARP / Zero Trust client orchestration API.
type Client struct {
	APIBase    string
	Profile    profile.ClientProfile
	HTTPClient *http.Client
	Now        func() time.Time
	Sleep      func(context.Context, time.Duration) error

	// AllowInsecureHTTP permits http:// APIBase in local unit tests only.
	AllowInsecureHTTP bool
}

// ValidateAPIBase verifies that apiBase is a clean HTTPS base URL (or HTTP only when allowInsecureHTTP is true).
// Error messages omit the raw input URL so accidental embedded credentials or query tokens cannot leak.
func ValidateAPIBase(apiBase string, allowInsecureHTTP bool) (string, error) {
	base := strings.TrimRight(strings.TrimSpace(apiBase), "/")
	if base == "" {
		base = DefaultAPIBase
	}
	u, err := url.Parse(base)
	if err != nil {
		return "", errors.New("invalid --api-base URL: malformed syntax")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(allowInsecureHTTP && scheme == "http") {
		return "", errors.New("invalid --api-base URL: must use https://")
	}
	if u.Host == "" {
		return "", errors.New("invalid --api-base URL: missing host")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("invalid --api-base URL: must not contain credentials, query, or fragment")
	}
	return base, nil
}

// NewClient constructs a WARP API client with the given client profile and HTTP client.
func NewClient(apiBase string, prof profile.ClientProfile, httpClient *http.Client) *Client {
	base := strings.TrimRight(strings.TrimSpace(apiBase), "/")
	if base == "" {
		base = DefaultAPIBase
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &Client{
		APIBase:    base,
		Profile:    prof,
		HTTPClient: httpClient,
		Now:        time.Now,
		Sleep:      defaultSleep,
	}
}

func defaultSleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// RegisterOptions configures a WireGuard device registration request.
type RegisterOptions struct {
	TeamToken      string
	TokenExpiresAt time.Time // Optional JWT expiry used to avoid futile rate-limit retries
	PublicKey      string
	DeviceName     string // Custom hostname displayed in Cloudflare Zero Trust dashboard
	Model          string
	OSVersion      string
	SerialNumber   string
	Locale         string
}

type registrationPayload struct {
	Type         string `json:"type,omitempty"`
	Model        string `json:"model,omitempty"`
	Name         string `json:"name,omitempty"`
	Key          string `json:"key"`
	KeyType      string `json:"key_type"`
	TunnelType   string `json:"tunnel_type"`
	TOS          string `json:"tos"`
	OSVersion    string `json:"os_version,omitempty"`
	SerialNumber string `json:"serial_number,omitempty"`
	Locale       string `json:"locale,omitempty"`
}

type patchDevicePayload struct {
	Name       string `json:"name,omitempty"`
	Key        string `json:"key,omitempty"`
	KeyType    string `json:"key_type,omitempty"`
	TunnelType string `json:"tunnel_type,omitempty"`
}

// RegistrationResponse mirrors the relevant fields returned by POST /v0/reg and PATCH /v0/reg/{id}.
type RegistrationResponse struct {
	ID         string             `json:"id"`
	Token      string             `json:"token"`
	Type       string             `json:"type"`
	Model      string             `json:"model"`
	Name       string             `json:"name"`
	Key        string             `json:"key"`
	KeyType    string             `json:"key_type"`
	TunnelType string             `json:"tunnel_type"`
	Account    AccountInfo        `json:"account"`
	Config     TunnelConfig       `json:"config"`
	Addresses  []InterfaceAddress `json:"addresses"` // Legacy top-level fallback
	Peers      []PeerInfo         `json:"peers"`     // Legacy top-level fallback
	Policy     PolicyInfo         `json:"policy"`
}

type AccountInfo struct {
	ID           string `json:"id"`
	AccountType  string `json:"account_type"`
	Organization string `json:"organization"`
	Managed      string `json:"managed"`
	License      string `json:"license"`
}

type TunnelConfig struct {
	ClientID  string        `json:"client_id"`
	Peers     []PeerInfo    `json:"peers"`
	Interface InterfaceInfo `json:"interface"`
}

type InterfaceInfo struct {
	Addresses InterfaceAddress `json:"addresses"`
}

type InterfaceAddress struct {
	V4 string `json:"v4"`
	V6 string `json:"v6"`
}

type PeerInfo struct {
	PublicKey string       `json:"public_key"`
	Endpoint  EndpointInfo `json:"endpoint"`
}

type EndpointInfo struct {
	V4    string `json:"v4"`
	V6    string `json:"v6"`
	Host  string `json:"host"`
	Ports []int  `json:"ports"`
}

type PolicyInfo struct {
	TunnelProtocol string `json:"tunnel_protocol"`
}

// APIError represents an HTTP error returned by the Cloudflare WARP API.
// Raw response bodies are neither retained nor included in Error() so echoed credentials
// cannot linger in memory or leak into logs.
type APIError struct {
	StatusCode  int
	ErrorCodes  []int
	RetryAfter  time.Duration
	rateLimited bool
}

func newAPIError(statusCode int, body []byte, retryAfter time.Duration) *APIError {
	codes := extractCloudflareErrorCodes(body)
	rateLimited := statusCode == http.StatusTooManyRequests ||
		bytes.Contains(body, []byte("error code: 1015")) ||
		bytes.Contains(body, []byte("Error 1015"))
	if !rateLimited {
		for _, code := range codes {
			if code == 1015 {
				rateLimited = true
				break
			}
		}
	}
	return &APIError{
		StatusCode:  statusCode,
		ErrorCodes:  codes,
		RetryAfter:  retryAfter,
		rateLimited: rateLimited,
	}
}

func parseRetryAfter(val string, now time.Time) time.Duration {
	v := strings.TrimSpace(val)
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs > 0 {
			return time.Duration(secs) * time.Second
		}
		return 0
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := t.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}

func (e *APIError) Error() string {
	if len(e.ErrorCodes) > 0 {
		parts := make([]string, len(e.ErrorCodes))
		for i, code := range e.ErrorCodes {
			parts[i] = fmt.Sprintf("%d", code)
		}
		return fmt.Sprintf("Cloudflare API returned HTTP %d (codes: %s)", e.StatusCode, strings.Join(parts, ", "))
	}
	return fmt.Sprintf("Cloudflare API returned HTTP %d", e.StatusCode)
}

func (e *APIError) isRateLimited() bool {
	return e.rateLimited
}

func extractCloudflareErrorCodes(body []byte) []int {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	var envelope struct {
		Code   int `json:"code"`
		Errors []struct {
			Code int `json:"code"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil
	}
	seen := make(map[int]struct{})
	var codes []int
	add := func(c int) {
		if c <= 0 {
			return
		}
		if _, ok := seen[c]; ok {
			return
		}
		seen[c] = struct{}{}
		codes = append(codes, c)
	}
	add(envelope.Code)
	for _, item := range envelope.Errors {
		add(item.Code)
	}
	return codes
}

var (
	// ErrMasquePolicy is returned when the Zero Trust organization enforces a non-WireGuard protocol (e.g. MASQUE).
	ErrMasquePolicy = errors.New("Zero Trust organization tunnel protocol is not WireGuard")

	// ErrProtocolUnconfirmed is returned when Cloudflare did not confirm a WireGuard tunnel protocol.
	ErrProtocolUnconfirmed = errors.New("unable to confirm WireGuard tunnel protocol from Cloudflare")

	// ErrNotTeamAccount is returned when registration falls back to a consumer/free account instead of Zero Trust.
	ErrNotTeamAccount = errors.New("registration did not bind to a Zero Trust team account")

	// ErrDeviceNameUnconfirmed is returned when Cloudflare does not confirm the requested custom device hostname.
	ErrDeviceNameUnconfirmed = errors.New("custom device hostname was not confirmed by Cloudflare")
)

type protocolState int

const (
	protocolUnknown protocolState = iota
	protocolWireGuard
	protocolIncompatible
)

// RegisterWireGuard registers a new Zero Trust WireGuard device, validates that:
//  1. APIBase uses HTTPS (unless AllowInsecureHTTP is enabled for tests),
//  2. Registration actually bound to a Zero Trust team account (otherwise auto-deletes the free device),
//  3. The admin panel's tunnel protocol is confirmed as WireGuard (if MASQUE/incompatible or
//     unconfirmable, immediately auto-deletes this registration and returns an error),
//  4. The custom hostname (DeviceName) is reflected on the device (falling back to PATCH if needed).
func (c *Client) RegisterWireGuard(ctx context.Context, opts RegisterOptions) (*RegistrationResponse, error) {
	if _, err := ValidateAPIBase(c.APIBase, c.AllowInsecureHTTP); err != nil {
		return nil, err
	}
	if strings.TrimSpace(opts.TeamToken) == "" {
		return nil, errors.New("team token is required")
	}
	if strings.TrimSpace(opts.PublicKey) == "" {
		return nil, errors.New("WireGuard public key is required")
	}

	model := strings.TrimSpace(opts.Model)
	if model == "" {
		model = c.Profile.DefaultModel
	}
	serial := strings.TrimSpace(opts.SerialNumber)
	if serial == "" {
		serial = randomHex(8) // 16 hex chars
	}
	locale := strings.TrimSpace(opts.Locale)
	if locale == "" {
		locale = "en_US"
	}
	deviceName := strings.TrimSpace(opts.DeviceName)

	now := c.Now
	if now == nil {
		now = time.Now
	}

	payload := registrationPayload{
		Type:         c.Profile.DeviceType,
		Model:        model,
		Name:         deviceName,
		Key:          opts.PublicKey,
		KeyType:      "curve25519",
		TunnelType:   "wireguard",
		TOS:          now().UTC().Format("2006-01-02T15:04:05.000Z"),
		OSVersion:    strings.TrimSpace(opts.OSVersion),
		SerialNumber: serial,
		Locale:       locale,
	}

	resp, err := c.registerWithRetry(ctx, opts.TeamToken, opts.TokenExpiresAt, payload)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(resp.ID) == "" {
		return nil, errors.New("Cloudflare API returned an unexpected registration payload (missing device id); please check your Cloudflare Zero Trust dashboard to verify whether a device was created")
	}

	// Guard 1: Verify Zero Trust team enrollment (expired JWTs can silently create a free device).
	if !isTeamAccount(resp.Account) {
		cleanupNote := c.cleanupDevice(ctx, resp)
		return nil, fmt.Errorf("%w (got account_type=%q); Team Token may have expired (60s TTL)%s",
			ErrNotTeamAccount, resp.Account.AccountType, cleanupNote)
	}

	// Guard 2: Strictly verify WireGuard compatibility (distinguishing confirmed / incompatible / unconfirmed).
	if err := c.verifyWireGuardProtocol(ctx, resp); err != nil {
		return nil, err
	}

	// Guard 3: Ensure custom hostname took effect; if POST /v0/reg ignored "name", follow up with PATCH
	// and verify the final confirmed name (via PATCH response or fallback GET).
	if deviceName != "" && resp.Name != deviceName {
		if strings.TrimSpace(resp.Token) == "" {
			return nil, fmt.Errorf("%w: requested %q, server reported %q%s",
				ErrDeviceNameUnconfirmed, deviceName, resp.Name, c.cleanupDevice(ctx, resp))
		}
		patched, patchErr := c.patchDeviceName(ctx, resp.ID, resp.Account.ID, resp.Token, deviceName, opts.PublicKey)
		if patchErr != nil {
			cleanupNote := c.cleanupDevice(ctx, resp)
			return nil, fmt.Errorf("device registered (%s) but failed to set custom hostname %q via PATCH: %w%s",
				resp.ID, deviceName, patchErr, cleanupNote)
		}
		if patched != nil {
			mergePatchedResponse(resp, patched)
		}

		// Re-check protocol after PATCH in case PATCH returned a conflicting policy or tunnel_type.
		if state, detected := classifyProtocol(resp, true); state == protocolIncompatible {
			cleanupNote := c.cleanupDevice(ctx, resp)
			return nil, fmt.Errorf("%w (policy.tunnel_protocol=%q, tunnel_type=%q; detected %q); this tool only supports WireGuard%s",
				ErrMasquePolicy, resp.Policy.TunnelProtocol, resp.TunnelType, detected, cleanupNote)
		}

		// If PATCH returned an empty name (e.g. HTTP 204 or minimal JSON), verify via GET.
		if patched == nil || strings.TrimSpace(patched.Name) == "" {
			fetched, fetchErr := c.getDevice(ctx, resp.ID, resp.Account.ID, resp.Token)
			if fetchErr != nil {
				cleanupNote := c.cleanupDevice(ctx, resp)
				return nil, fmt.Errorf("%w: PATCH succeeded without echoing name and GET verification failed: %w%s",
					ErrDeviceNameUnconfirmed, fetchErr, cleanupNote)
			}
			if fetched != nil {
				if state, detected := classifyProtocol(fetched, true); state == protocolIncompatible {
					cleanupNote := c.cleanupDevice(ctx, resp)
					return nil, fmt.Errorf("%w (policy.tunnel_protocol=%q, tunnel_type=%q; detected %q); this tool only supports WireGuard%s",
						ErrMasquePolicy, fetched.Policy.TunnelProtocol, fetched.TunnelType, detected, cleanupNote)
				}
				resp.Name = fetched.Name
				mergePatchedResponse(resp, fetched)
			}
		}

		if resp.Name != deviceName {
			cleanupNote := c.cleanupDevice(ctx, resp)
			return nil, fmt.Errorf("%w: requested %q, server reported %q%s",
				ErrDeviceNameUnconfirmed, deviceName, resp.Name, cleanupNote)
		}
	}

	// Guard 4: Ensure rollback credentials are present before treating registration as complete.
	if strings.TrimSpace(resp.Token) == "" {
		return nil, fmt.Errorf("Cloudflare API returned an incomplete registration response (missing device token)%s", c.cleanupDevice(ctx, resp))
	}

	return resp, nil
}

func (c *Client) verifyWireGuardProtocol(ctx context.Context, resp *RegistrationResponse) error {
	state, detected := classifyProtocol(resp, false)
	switch state {
	case protocolWireGuard:
		return nil
	case protocolIncompatible:
		cleanupNote := c.cleanupDevice(ctx, resp)
		return fmt.Errorf("%w (policy.tunnel_protocol=%q, tunnel_type=%q; detected %q); this tool only supports WireGuard%s",
			ErrMasquePolicy, resp.Policy.TunnelProtocol, resp.TunnelType, detected, cleanupNote)
	}

	// POST response did not carry policy.tunnel_protocol; perform a GET lookup and do not ignore errors.
	if strings.TrimSpace(resp.ID) == "" || strings.TrimSpace(resp.Token) == "" {
		return fmt.Errorf("%w (registration response missing policy.tunnel_protocol and device credentials for verification)%s",
			ErrProtocolUnconfirmed, c.cleanupDevice(ctx, resp))
	}
	fetched, fetchErr := c.getDevice(ctx, resp.ID, resp.Account.ID, resp.Token)
	if fetchErr != nil {
		cleanupNote := c.cleanupDevice(ctx, resp)
		return fmt.Errorf("%w: failed to fetch device policy for verification: %w%s",
			ErrProtocolUnconfirmed, fetchErr, cleanupNote)
	}
	if fetched == nil {
		cleanupNote := c.cleanupDevice(ctx, resp)
		return fmt.Errorf("%w (empty response from GET device verification)%s", ErrProtocolUnconfirmed, cleanupNote)
	}
	// Evaluate protocol confirmation against the freshly fetched GET response itself
	// (do not let a POST echo of tunnel_type mask an empty GET response).
	state, detected = classifyProtocol(fetched, true)
	mergePatchedResponse(resp, fetched)
	switch state {
	case protocolWireGuard:
		return nil
	case protocolIncompatible:
		cleanupNote := c.cleanupDevice(ctx, resp)
		return fmt.Errorf("%w (policy.tunnel_protocol=%q, tunnel_type=%q; detected %q); this tool only supports WireGuard%s",
			ErrMasquePolicy, fetched.Policy.TunnelProtocol, fetched.TunnelType, detected, cleanupNote)
	default:
		cleanupNote := c.cleanupDevice(ctx, resp)
		return fmt.Errorf("%w (policy.tunnel_protocol=%q, tunnel_type=%q after GET verification)%s",
			ErrProtocolUnconfirmed, fetched.Policy.TunnelProtocol, fetched.TunnelType, cleanupNote)
	}
}

// classifyProtocol distinguishes confirmed WireGuard, explicitly incompatible protocols (e.g. MASQUE),
// and unknown/unconfirmed states. When allowTunnelTypeFallback is false (right after POST), an empty
// policy.tunnel_protocol is treated as unknown so we always verify against GET.
func classifyProtocol(resp *RegistrationResponse, allowTunnelTypeFallback bool) (protocolState, string) {
	policyProto := strings.ToLower(strings.TrimSpace(resp.Policy.TunnelProtocol))
	tunType := strings.ToLower(strings.TrimSpace(resp.TunnelType))

	if policyProto != "" && policyProto != "wireguard" {
		return protocolIncompatible, policyProto
	}
	if tunType != "" && tunType != "wireguard" {
		return protocolIncompatible, tunType
	}
	if policyProto == "wireguard" {
		return protocolWireGuard, "wireguard"
	}
	if allowTunnelTypeFallback && tunType == "wireguard" {
		return protocolWireGuard, "wireguard"
	}
	return protocolUnknown, ""
}

func (c *Client) registerWithRetry(ctx context.Context, teamToken string, tokenExpiresAt time.Time, payload registrationPayload) (*RegistrationResponse, error) {
	const maxAttempts = 3
	nowFn := c.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		var resp RegistrationResponse
		err := c.doJSON(ctx, http.MethodPost, "/v0/reg", map[string]string{
			"Cf-Access-Jwt-Assertion": teamToken,
		}, payload, &resp)
		if err == nil {
			return &resp, nil
		}
		lastErr = err
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.isRateLimited() && attempt < maxAttempts-1 {
			wait := defaultRetryDelay
			if apiErr.RetryAfter > 0 {
				wait = apiErr.RetryAfter
			}
			if !tokenExpiresAt.IsZero() && !nowFn().Add(wait).Before(tokenExpiresAt) {
				return nil, fmt.Errorf("%w: cannot wait %s for rate-limit retry before Team Token expires at %s; please re-authenticate for a fresh token",
					apiErr, wait.Round(time.Second), tokenExpiresAt.Local().Format("15:04:05"))
			}
			sleepFn := c.Sleep
			if sleepFn == nil {
				sleepFn = defaultSleep
			}
			if sErr := sleepFn(ctx, wait); sErr != nil {
				return nil, sErr
			}
			continue
		}
		return nil, err
	}
	return nil, lastErr
}

func (c *Client) getDevice(ctx context.Context, deviceID, accountID, deviceToken string) (*RegistrationResponse, error) {
	headers := map[string]string{
		"Authorization": "Bearer " + deviceToken,
	}
	var resp RegistrationResponse
	err := c.doJSON(ctx, http.MethodGet, "/v0/reg/"+deviceID, headers, nil, &resp)
	if err == nil {
		return &resp, nil
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound && accountID != "" {
		var fallback RegistrationResponse
		fbErr := c.doJSON(ctx, http.MethodGet, fmt.Sprintf("/v0/accounts/%s/reg/%s", accountID, deviceID), headers, nil, &fallback)
		if fbErr == nil {
			return &fallback, nil
		}
		return nil, fmt.Errorf("primary GET /v0/reg/%s returned HTTP 404; fallback account endpoint failed: %w", deviceID, fbErr)
	}
	return nil, err
}

func (c *Client) patchDeviceName(ctx context.Context, deviceID, accountID, deviceToken, name, pubKey string) (*RegistrationResponse, error) {
	body := patchDevicePayload{
		Name:       name,
		Key:        pubKey,
		KeyType:    "curve25519",
		TunnelType: "wireguard",
	}
	headers := map[string]string{
		"Authorization": "Bearer " + deviceToken,
	}

	var resp RegistrationResponse
	err := c.doJSON(ctx, http.MethodPatch, "/v0/reg/"+deviceID, headers, body, &resp)
	if err == nil {
		return &resp, nil
	}

	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound && accountID != "" {
		var fallback RegistrationResponse
		fbErr := c.doJSON(ctx, http.MethodPatch, fmt.Sprintf("/v0/accounts/%s/reg/%s", accountID, deviceID), headers, body, &fallback)
		if fbErr == nil {
			return &fallback, nil
		}
		return nil, fmt.Errorf("primary PATCH /v0/reg/%s returned HTTP 404; fallback account endpoint failed: %w", deviceID, fbErr)
	}
	return nil, err
}

// DeleteDevice removes a device registration from Cloudflare using its device bearer token.
func (c *Client) DeleteDevice(ctx context.Context, deviceID, accountID, deviceToken string) error {
	if _, err := ValidateAPIBase(c.APIBase, c.AllowInsecureHTTP); err != nil {
		return err
	}
	if deviceID == "" || deviceToken == "" {
		return errors.New("device ID and device token are required for deletion")
	}
	headers := map[string]string{
		"Authorization": "Bearer " + deviceToken,
	}
	err := c.doJSON(ctx, http.MethodDelete, "/v0/reg/"+deviceID, headers, nil, nil)
	if err == nil {
		return nil
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound && accountID != "" {
		if fbErr := c.doJSON(ctx, http.MethodDelete, fmt.Sprintf("/v0/accounts/%s/reg/%s", accountID, deviceID), headers, nil, nil); fbErr != nil {
			return fmt.Errorf("primary DELETE /v0/reg/%s returned HTTP 404; fallback account endpoint failed: %w", deviceID, fbErr)
		}
		return nil
	}
	return err
}

func (c *Client) cleanupDevice(ctx context.Context, resp *RegistrationResponse) string {
	if resp == nil || strings.TrimSpace(resp.ID) == "" {
		return " (no device ID/token available for auto-cleanup; please check Cloudflare Zero Trust dashboard)"
	}
	id := strings.TrimSpace(resp.ID)
	if strings.TrimSpace(resp.Token) == "" {
		return fmt.Sprintf(" (device %s may have been created on Cloudflare, but response omitted device token for auto-delete; please check and delete device %s manually in Cloudflare Zero Trust dashboard)", id, id)
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := c.DeleteDevice(cleanupCtx, id, resp.Account.ID, resp.Token); err != nil {
		return fmt.Sprintf(" (auto-delete of device %s failed: %v; please delete device %s manually in Cloudflare Zero Trust dashboard)", id, err, id)
	}
	return fmt.Sprintf(" (auto-deleted device %s)", id)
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

func isRedirectStatus(code int) bool {
	switch code {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func (c *Client) doJSON(ctx context.Context, method, path string, extraHeaders map[string]string, reqBody any, out any) error {
	baseStr, err := ValidateAPIBase(c.APIBase, c.AllowInsecureHTTP)
	if err != nil {
		return err
	}
	baseURL, err := url.Parse(baseStr)
	if err != nil {
		return err
	}

	var encodedBody []byte
	if reqBody != nil {
		encodedBody, err = json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal request JSON: %w", err)
		}
	}

	// Copy HTTPClient and enforce a single shared deadline across the entire redirect chain
	// (inheriting any earlier caller deadline). Disable net/http automatic redirects so Go never
	// parses raw untrusted Location headers into error text and never rewrites POST/PATCH/DELETE.
	timeout := c.HTTPClient.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	chainCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	httpClient := *c.HTTPClient
	httpClient.Timeout = 0
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	curURL, err := url.Parse(baseStr + path)
	if err != nil {
		return fmt.Errorf("build request URL for %s %s: invalid URL", method, path)
	}

	const maxGetRedirects = 5
	for hop := 0; ; hop++ {
		var bodyReader io.Reader
		if encodedBody != nil {
			bodyReader = bytes.NewReader(encodedBody)
		}
		req, err := http.NewRequestWithContext(chainCtx, method, curURL.String(), bodyReader)
		if err != nil {
			return fmt.Errorf("build HTTP request %s %s: invalid request", method, path)
		}
		req.Header.Set("User-Agent", c.Profile.UserAgent)
		req.Header.Set("CF-Client-Version", c.Profile.CFClientVersion)
		req.Header.Set("Accept", "application/json")
		if encodedBody != nil {
			req.Header.Set("Content-Type", "application/json; charset=UTF-8")
		}
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}

		resp, err := httpClient.Do(req)
		if err != nil {
			return fmt.Errorf("request %s %s (%s): %s", method, path, baseURL.Host, classifyTransportError(err))
		}

		if isRedirectStatus(resp.StatusCode) {
			loc := resp.Header.Get("Location")
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			_ = resp.Body.Close()

			if method != http.MethodGet && method != http.MethodHead {
				return fmt.Errorf("blocked redirect on %s %s (HTTP %d)", method, path, resp.StatusCode)
			}
			if loc == "" {
				return fmt.Errorf("blocked redirect on %s %s: missing Location header", method, path)
			}
			if hop >= maxGetRedirects {
				return fmt.Errorf("request %s %s: stopped after too many redirects", method, path)
			}
			ref, parseErr := url.Parse(strings.TrimSpace(loc))
			if parseErr != nil {
				return fmt.Errorf("blocked redirect on %s %s: malformed Location header", method, path)
			}
			nextURL := curURL.ResolveReference(ref)
			if !strings.EqualFold(nextURL.Scheme, baseURL.Scheme) || !strings.EqualFold(nextURL.Host, baseURL.Host) {
				return fmt.Errorf("blocked cross-origin redirect from %s to %s (preventing credential forwarding)",
					baseURL.Host, nextURL.Host)
			}
			curURL = nextURL
			continue
		}

		respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes+1))
		_ = resp.Body.Close()
		if readErr != nil {
			return fmt.Errorf("read response from %s %s (%s): %s", method, path, baseURL.Host, classifyTransportError(readErr))
		}
		if len(respBytes) > maxAPIResponseBytes {
			if method == http.MethodPost && path == "/v0/reg" {
				return fmt.Errorf("response from %s %s (%s) exceeded maximum allowed size (%d bytes); registration may have been created on Cloudflare—please check your Zero Trust dashboard",
					method, path, baseURL.Host, maxAPIResponseBytes)
			}
			return fmt.Errorf("response from %s %s (%s) exceeded maximum allowed size (%d bytes)",
				method, path, baseURL.Host, maxAPIResponseBytes)
		}

		nowFn := c.Now
		if nowFn == nil {
			nowFn = time.Now
		}
		retryAfter := parseRetryAfter(resp.Header.Get("Retry-After"), nowFn())
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return newAPIError(resp.StatusCode, respBytes, retryAfter)
		}

		if len(bytes.TrimSpace(respBytes)) > 0 {
			if err := decodeAPIResponse(resp.StatusCode, respBytes, retryAfter, out); err != nil {
				var apiErr *APIError
				if errors.As(err, &apiErr) {
					return apiErr
				}
				if method == http.MethodPost && path == "/v0/reg" {
					return fmt.Errorf("decode JSON response from %s %s: %w (registration may have been created on Cloudflare—please check your Zero Trust dashboard)", method, path, err)
				}
				return fmt.Errorf("decode JSON response from %s %s: %w", method, path, err)
			}
		}
		return nil
	}
}

// decodeAPIResponse handles both Cloudflare v4 enveloped responses
// ({"result": {...}, "success": true, "errors": [...]}) used by /v0/reg
// and unwrapped flat JSON objects used by legacy endpoints.
// Even when out is nil (e.g. DELETE), any non-empty body must be valid JSON and
// must not carry "success": false; decode errors never echo raw response text.
func decodeAPIResponse(statusCode int, respBytes []byte, retryAfter time.Duration, out any) error {
	var env struct {
		Result  json.RawMessage `json:"result"`
		Success *bool           `json:"success"`
	}
	if err := json.Unmarshal(respBytes, &env); err != nil {
		return errors.New("invalid JSON response body")
	}
	if env.Success != nil && !*env.Success {
		return newAPIError(statusCode, respBytes, retryAfter)
	}
	if out == nil {
		return nil
	}
	if trimmed := bytes.TrimSpace(env.Result); len(trimmed) > 0 {
		if bytes.Equal(trimmed, []byte("null")) {
			return nil
		}
		if err := json.Unmarshal(trimmed, out); err != nil {
			return errors.New("invalid JSON result payload")
		}
		return nil
	}
	if err := json.Unmarshal(respBytes, out); err != nil {
		return errors.New("invalid JSON response payload")
	}
	return nil
}

func isTeamAccount(a AccountInfo) bool {
	if strings.Contains(strings.ToLower(a.AccountType), "team") {
		return true
	}
	if strings.TrimSpace(a.Organization) != "" {
		return true
	}
	return false
}

func mergePatchedResponse(dst, patched *RegistrationResponse) {
	if patched.Name != "" {
		dst.Name = patched.Name
	}
	if patched.TunnelType != "" {
		dst.TunnelType = patched.TunnelType
	}
	if patched.Policy.TunnelProtocol != "" {
		dst.Policy = patched.Policy
	}
	if patched.Config.ClientID != "" {
		dst.Config.ClientID = patched.Config.ClientID
	}
	if patched.Config.Interface.Addresses.V4 != "" {
		dst.Config.Interface.Addresses.V4 = patched.Config.Interface.Addresses.V4
	}
	if patched.Config.Interface.Addresses.V6 != "" {
		dst.Config.Interface.Addresses.V6 = patched.Config.Interface.Addresses.V6
	}
	if len(patched.Config.Peers) > 0 {
		dst.Config.Peers = patched.Config.Peers
	}
}

func randomHex(numBytes int) string {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "0000000000000000"
	}
	return hex.EncodeToString(b)
}
