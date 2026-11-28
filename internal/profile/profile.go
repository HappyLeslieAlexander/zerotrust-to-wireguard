package profile

import (
	"fmt"
	"sort"
	"strings"
)

// ClientProfile describes the HTTP headers and device metadata used to mimic
// an official Cloudflare One / WARP client.
type ClientProfile struct {
	Key             string // canonical preset key: linux, macos, windows, android, ios
	UserAgent       string // HTTP User-Agent header
	CFClientVersion string // HTTP CF-Client-Version header
	DeviceType      string // Registration payload "type" field
	DefaultModel    string // Default registration payload "model" field
	DefaultOSVer    string // Optional default "os_version"
}

const (
	// LatestDesktopVersion is the latest verified Cloudflare One / WARP desktop GA release (Linux/macOS/Windows).
	LatestDesktopVersion = "2026.8.2115.0"
	// LatestAndroidVersion is the latest verified Cloudflare One Agent Android release.
	LatestAndroidVersion = "2.5.7"
	// LatestIOSVersion is the latest verified Cloudflare One Agent iOS release (App Store).
	LatestIOSVersion = "1.12.7"
)

var presets = map[string]ClientProfile{
	"linux": {
		Key:             "linux",
		UserAgent:       "WARP for Linux",
		CFClientVersion: "l-" + LatestDesktopVersion,
		DeviceType:      "Linux",
		DefaultModel:    "PC",
	},
	"macos": {
		Key:             "macos",
		UserAgent:       "WARP for macOS",
		CFClientVersion: "m-" + LatestDesktopVersion,
		DeviceType:      "macOS",
		DefaultModel:    "Mac",
	},
	"windows": {
		Key:             "windows",
		UserAgent:       "WARP for Windows",
		CFClientVersion: "w-" + LatestDesktopVersion,
		DeviceType:      "Windows",
		DefaultModel:    "PC",
	},
	"android": {
		Key:             "android",
		UserAgent:       "WARP for Android",
		CFClientVersion: "a-" + LatestAndroidVersion,
		DeviceType:      "Android",
		DefaultModel:    "Android",
	},
	"ios": {
		Key:             "ios",
		UserAgent:       "WARP for iOS",
		CFClientVersion: "i-" + LatestIOSVersion,
		DeviceType:      "iOS",
		DefaultModel:    "iPhone",
	},
}

var aliases = map[string]string{
	"linux":            "linux",
	"warp for linux":   "linux",
	"macos":            "macos",
	"mac":              "macos",
	"darwin":           "macos",
	"osx":              "macos",
	"warp for macos":   "macos",
	"windows":          "windows",
	"win":              "windows",
	"win32":            "windows",
	"warp for windows": "windows",
	"android":          "android",
	"warp for android": "android",
	"ios":              "ios",
	"iphone":           "ios",
	"ipad":             "ios",
	"warp for ios":     "ios",
}

// Default returns the default Linux client profile.
func Default() ClientProfile {
	return presets["linux"]
}

// Presets returns all built-in profiles in deterministic order.
func Presets() []ClientProfile {
	keys := make([]string, 0, len(presets))
	for k := range presets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]ClientProfile, 0, len(keys))
	for _, k := range keys {
		out = append(out, presets[k])
	}
	return out
}

// Resolve builds a ClientProfile from a user-supplied User-Agent (or preset short name)
// plus optional overrides for CF-Client-Version and DeviceType.
//
// Rules:
//   - Empty userAgent defaults to the Linux preset ("WARP for Linux", "l-2026.8.2115.0").
//   - Preset names/aliases (e.g. "linux", "macos", "windows", "android", "ios") expand to
//     the canonical official User-Agent and its latest CF-Client-Version.
//   - Custom User-Agent strings are preserved verbatim while automatically inferring the
//     best matching platform's latest CF-Client-Version (falling back to Linux if unknown).
//   - Explicit cfClientVersion / deviceType arguments override the inferred values.
func Resolve(userAgent, cfClientVersion, deviceType string) ClientProfile {
	ua := strings.TrimSpace(userAgent)
	var p ClientProfile

	if ua == "" {
		p = Default()
	} else if key, ok := aliases[strings.ToLower(ua)]; ok {
		p = presets[key]
	} else {
		p = inferFromCustomUA(ua)
		p.UserAgent = ua
	}

	if v := strings.TrimSpace(cfClientVersion); v != "" {
		p.CFClientVersion = v
	}
	if dt := strings.TrimSpace(deviceType); dt != "" {
		p.DeviceType = dt
	}
	return p
}

func inferFromCustomUA(ua string) ClientProfile {
	lower := strings.ToLower(ua)
	switch {
	// Check mobile indicators before macOS/Darwin because real iOS UAs contain "like Mac OS X" or "Darwin".
	case strings.Contains(lower, "iphone") || strings.Contains(lower, "ipad") ||
		strings.Contains(lower, "ipod") || strings.Contains(lower, "cfnetwork") ||
		strings.Contains(lower, "ios"):
		return presets["ios"]
	case strings.Contains(lower, "android") || strings.Contains(lower, "okhttp"):
		return presets["android"]
	case strings.Contains(lower, "macos") || strings.Contains(lower, "mac os") ||
		strings.Contains(lower, "macintosh") || strings.Contains(lower, "darwin"):
		return presets["macos"]
	case strings.Contains(lower, "windows") || strings.Contains(lower, "win64") || strings.Contains(lower, "win32"):
		return presets["windows"]
	default:
		return presets["linux"]
	}
}

// FormatPresets returns a human-readable table of all built-in presets.
func FormatPresets() string {
	var b strings.Builder
	b.WriteString("Built-in client profiles:\n")
	for _, p := range Presets() {
		marker := ""
		if p.Key == "linux" {
			marker = " (default)"
		}
		fmt.Fprintf(&b, "  %-9s User-Agent: %-18s CF-Client-Version: %-17s type: %s%s\n",
			p.Key, p.UserAgent, p.CFClientVersion, p.DeviceType, marker)
	}
	return b.String()
}
