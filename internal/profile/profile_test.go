package profile

import "testing"

func TestResolvePresets(t *testing.T) {
	tests := []struct {
		name            string
		ua              string
		cfVerOverride   string
		devTypeOverride string
		wantUA          string
		wantCFVer       string
		wantDevType     string
	}{
		{
			name:        "empty defaults to linux",
			ua:          "",
			wantUA:      "WARP for Linux",
			wantCFVer:   "l-" + LatestDesktopVersion,
			wantDevType: "Linux",
		},
		{
			name:        "linux preset",
			ua:          "linux",
			wantUA:      "WARP for Linux",
			wantCFVer:   "l-" + LatestDesktopVersion,
			wantDevType: "Linux",
		},
		{
			name:        "macos preset alias",
			ua:          "mac",
			wantUA:      "WARP for macOS",
			wantCFVer:   "m-" + LatestDesktopVersion,
			wantDevType: "macOS",
		},
		{
			name:        "windows preset",
			ua:          "windows",
			wantUA:      "WARP for Windows",
			wantCFVer:   "w-" + LatestDesktopVersion,
			wantDevType: "Windows",
		},
		{
			name:        "android preset",
			ua:          "android",
			wantUA:      "WARP for Android",
			wantCFVer:   "a-" + LatestAndroidVersion,
			wantDevType: "Android",
		},
		{
			name:        "ios preset",
			ua:          "ios",
			wantUA:      "WARP for iOS",
			wantCFVer:   "i-" + LatestIOSVersion,
			wantDevType: "iOS",
		},
		{
			name:        "exact official UA string",
			ua:          "WARP for macOS",
			wantUA:      "WARP for macOS",
			wantCFVer:   "m-" + LatestDesktopVersion,
			wantDevType: "macOS",
		},
		{
			name:        "custom iOS CFNetwork UA preserves verbatim UA and infers iOS version",
			ua:          "CloudflareOneAgent/1.12.7 CFNetwork/1568.100.1 Darwin/24.0.0",
			wantUA:      "CloudflareOneAgent/1.12.7 CFNetwork/1568.100.1 Darwin/24.0.0",
			wantCFVer:   "i-" + LatestIOSVersion,
			wantDevType: "iOS",
		},
		{
			name:        "real Safari iPhone UA with like Mac OS X infers iOS not macOS",
			ua:          "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
			wantUA:      "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
			wantCFVer:   "i-" + LatestIOSVersion,
			wantDevType: "iOS",
		},
		{
			name:        "real Safari iPad UA with like Mac OS X infers iOS not macOS",
			ua:          "Mozilla/5.0 (iPad; CPU OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
			wantUA:      "Mozilla/5.0 (iPad; CPU OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
			wantCFVer:   "i-" + LatestIOSVersion,
			wantDevType: "iOS",
		},
		{
			name:        "custom Windows UA preserves verbatim UA and infers Windows version",
			ua:          "MyCorpClient/1.0 (Windows NT 10.0; Win64)",
			wantUA:      "MyCorpClient/1.0 (Windows NT 10.0; Win64)",
			wantCFVer:   "w-" + LatestDesktopVersion,
			wantDevType: "Windows",
		},
		{
			name:        "custom unknown UA preserves verbatim UA and falls back to Linux version",
			ua:          "CustomAgent/2.0",
			wantUA:      "CustomAgent/2.0",
			wantCFVer:   "l-" + LatestDesktopVersion,
			wantDevType: "Linux",
		},
		{
			name:            "explicit overrides take precedence",
			ua:              "linux",
			cfVerOverride:   "l-2026.9.2663.1",
			devTypeOverride: "CustomOS",
			wantUA:          "WARP for Linux",
			wantCFVer:       "l-2026.9.2663.1",
			wantDevType:     "CustomOS",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Resolve(tc.ua, tc.cfVerOverride, tc.devTypeOverride)
			if got.UserAgent != tc.wantUA {
				t.Errorf("UserAgent = %q, want %q", got.UserAgent, tc.wantUA)
			}
			if got.CFClientVersion != tc.wantCFVer {
				t.Errorf("CFClientVersion = %q, want %q", got.CFClientVersion, tc.wantCFVer)
			}
			if got.DeviceType != tc.wantDevType {
				t.Errorf("DeviceType = %q, want %q", got.DeviceType, tc.wantDevType)
			}
		})
	}
}

func TestPresetsContainAllFivePlatforms(t *testing.T) {
	all := Presets()
	if len(all) != 5 {
		t.Fatalf("len(Presets()) = %d, want 5", len(all))
	}
	want := map[string]bool{"linux": false, "macos": false, "windows": false, "android": false, "ios": false}
	for _, p := range all {
		if _, ok := want[p.Key]; !ok {
			t.Errorf("unexpected preset key %q", p.Key)
		}
		want[p.Key] = true
	}
	for k, seen := range want {
		if !seen {
			t.Errorf("missing platform preset %q", k)
		}
	}
}
