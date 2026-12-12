package webvpn

import (
	"strings"
	"testing"
)

func TestURLMapping(t *testing.T) {
	for _, tc := range []struct {
		raw, label, tail string
	}{
		{"http://A", "A", ""},
		{"http://A:0", "A-0-p", ""},
		{"https://A", "A-s", ""},
		{"https://A:0", "A-0-p-s", ""},
		{"http://A.B", "A-B", ""},
		{"http://A-B", "A--B", ""},
		{"HTTPS://A-B.C:65535/a%2Fb?x=%252f&y=#p%2Fq", "A--B-C-65535-p-s", "/a%2Fb?x=%252f&y=#p%2Fq"},
		{"example.org/path?next=https://elsewhere.test/", "example-org-s", "/path?next=https://elsewhere.test/"},
		{"example.org:443?#", "example-org-443-p-s", "?#"},
		{"http://192.0.2.1/", "192-0-2-1", "/"},
		{"https://" + strings.Repeat("a", 61), strings.Repeat("a", 61) + "-s", ""},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			wantHost := tc.label + ".hitsz.edu.cn"
			wantURL := "https://" + wantHost + tc.tail
			if got, err := URL(tc.raw); err != nil || got != wantURL {
				t.Errorf("URL(%q) = %q, %v; want %q", tc.raw, got, err, wantURL)
			}
			if got, err := Host(tc.raw); err != nil || got != wantHost {
				t.Errorf("Host(%q) = %q, %v; want %q", tc.raw, got, err, wantHost)
			}
		})
	}
}

func TestURLMappingRejectsInvalidInput(t *testing.T) {
	for _, raw := range []string{
		"", "https:///path", "//example.org/path", "http:/example.org",
		"ftp://example.org", "https://user@example.org", "https://@example.org",
		"example.org:", "example.org:-1", "example.org:65536", "example.org:abc",
		"[::1]", "https://[2001:db8::1]:443", "https://[fe80::1%25eth0]", "2001:db8::1",
		".example.org", "example..org", "example.org.", "-example.org", "example-.org",
		"exam_ple.org", "例子.org", "K.org", "example.org/%zz",
		"https://" + strings.Repeat("a", 62),
		"http://" + strings.Repeat("a", 61) + ":0",
		"http://" + strings.Repeat("a-", 21) + "a",
	} {
		t.Run(raw, func(t *testing.T) {
			if got, err := URL(raw); err == nil {
				t.Errorf("URL(%q) = %q; want an error", raw, got)
			}
			if got, err := Host(raw); err == nil {
				t.Errorf("Host(%q) = %q; want an error", raw, got)
			}
		})
	}
}
