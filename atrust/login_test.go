package atrust

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestWebVPNAccess(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "session")
	t.Setenv("HITSZ_WEBVPN_SESSION", file)
	const cookie = "sdp_user_token=test"
	if err := os.WriteFile(file, []byte(cookie), 0600); err != nil {
		t.Fatal(err)
	}
	const target = "https://my--site-org-8080-p.hitsz.edu.cn/a%2Fb?q=1"
	for _, tc := range []struct {
		raw, want string
		code      int
	}{
		{"http://my-site.org:8080/a%2Fb?q=1", target, 200},
		{target, target, 204},
		{"https://example.org/", "https://example-org-s.hitsz.edu.cn/", 403},
		{"https://example-org-s.hitsz.edu.cn/", "https://example-org-s.hitsz.edu.cn/", 302},
		{"example-org-s.hitsz.edu.cn.test/", "https://example--org--s-hitsz-edu-cn-test-s.hitsz.edu.cn/", 404},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			var out strings.Builder
			err := testURL(t.Context(), &out, tc.raw, roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.UserAgent() != "Mozilla/5.0" {
					t.Fatalf("unexpected WebVPN User-Agent: %q", req.UserAgent())
				}
				if req.URL.String() != tc.want || req.Header.Get("Cookie") != cookie {
					t.Fatalf("unexpected destination or cookie: %s", req.URL)
				}
				resp := &http.Response{StatusCode: tc.code, Body: http.NoBody, Header: make(http.Header)}
				if tc.code == 302 {
					resp.Header.Set("Location", "https://trust.hitsz.edu.cn/")
				}
				return resp, nil
			}))
			if err != nil {
				out.WriteString(err.Error())
			}
			want := fmt.Sprintf("WebVPN: %s\nHTTP %d", tc.want, tc.code)
			if !strings.HasPrefix(out.String(), want) || (err != nil) != (tc.code >= 300) || errors.Is(err, loginRequired) != (tc.code == 302) {
				t.Fatalf("result: %s", out.String())
			}
		})
	}
}

func TestPortalTicket(t *testing.T) {
	u, _ := url.Parse("https://trust.hitsz.edu.cn:443/portal/shortcut.html")
	u.RawQuery = url.Values{"data": {`{"ticket":"a+b/c=","other":1}`}}.Encode()
	if got, err := portalTicket(u); err != nil || got != "a+b/c=" {
		t.Fatalf("ticket = %q, err = %v", got, err)
	}
	for _, bad := range []string{"", "raw", `{}`, `{"ticket":""}`} {
		u.RawQuery = url.Values{"data": {bad}}.Encode()
		if _, err := portalTicket(u); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestRegistration(t *testing.T) {
	for _, tc := range []struct {
		status     int
		body, want string
	}{
		{200, `{"code":0}`, ""},
		{403, "<html>", "HTTP 403"},
		{200, "", "响应为空"},
		{200, "<html>private", "格式异常"},
		{200, `{}`, "缺少 code"},
		{200, `{"code":42}`, "code 42"},
	} {
		err := checkRegistration(&http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))})
		if (err == nil) != (tc.want == "") || err != nil && (!strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "private")) {
			t.Fatalf("%+v: %v", tc, err)
		}
	}
}

func TestQRForm(t *testing.T) {
	page := []byte(`<form method="post" id="qrLoginForm"><input type="hidden" name="lt" value=""><input type="hidden" name="uuid" value=""><input type="hidden" name="execution" value="e1s1"><input type="hidden" name="_eventId" value="submit"></form>`)
	block := qrForm.FindSubmatch(page)
	if block == nil {
		t.Fatal("qrLoginForm not found")
	}
	form := map[string]string{}
	for _, m := range hidden.FindAllSubmatch(block[1], -1) {
		form[string(m[1])] = string(m[2])
	}
	if form["execution"] != "e1s1" || form["_eventId"] != "submit" || len(form) != 4 {
		t.Fatalf("%v", form)
	}
}

func TestSessionPath(t *testing.T) {
	base := t.TempDir()
	xdg := filepath.Join(base, "state")
	for _, tc := range []struct {
		name, xdg, override, want string
	}{
		{"XDG", xdg, "", filepath.Join(xdg, "hitsz-atrust", "session")},
		{"home", "", "", filepath.Join(base, ".local", "state", "hitsz-atrust", "session")},
		{"relative XDG", "state", "", filepath.Join(base, ".local", "state", "hitsz-atrust", "session")},
		{"override", xdg, filepath.Join(base, "private", "custom"), filepath.Join(base, "private", "custom")},
		{"relative override", xdg, "private/session", ""},
		{"path traversal", xdg, base + "/private/../session", ""},
		{"trailing separator", xdg, base + "/private/", ""},
		{"root", xdg, "/", ""},
		{"newline", xdg, base + "/private/session\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", base)
			t.Setenv("XDG_STATE_HOME", tc.xdg)
			t.Setenv("HITSZ_WEBVPN_SESSION", tc.override)
			got, err := SessionPath()
			if got != tc.want || (err != nil) != (tc.want == "") {
				t.Fatalf("SessionPath() = %q, %v; want %q", got, err, tc.want)
			}
			if tc.want == "" {
				return
			}
			if err := Status(context.Background()); !errors.Is(err, loginRequired) {
				t.Fatalf("status of missing session: %v", err)
			}
			if err := Logout(); err != nil {
				t.Fatalf("logout of missing session: %v", err)
			}
			if _, err := os.Lstat(filepath.Dir(got)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("read-only path resolution or missing-session operation created directory: %v", err)
			}
		})
	}
}

func TestPrivateAtomicSession(t *testing.T) {
	file := filepath.Join(t.TempDir(), "private", "custom")
	t.Setenv("HITSZ_WEBVPN_SESSION", file)
	dir, name, err := openSession(true)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	const old = "sdp_user_token=old"
	const current = "sdp_user_token=test"
	if err := save(dir, name, old); err != nil {
		t.Fatal(err)
	}
	previous, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer previous.Close()
	if err := save(dir, name, current); err != nil {
		t.Fatal(err)
	}
	if data, err := io.ReadAll(previous); err != nil || string(data) != old {
		t.Fatalf("replacement modified previous inode: %q, %v", data, err)
	}
	if err := save(dir, name, "bad"); err == nil {
		t.Fatal("invalid session replaced a working one")
	}
	if got, err := load(dir, name); err != nil || got != current {
		t.Fatalf("session = %q, %v; want %q", got, err, current)
	}
	for _, path := range []string{filepath.Dir(file), file} {
		want := os.FileMode(0600)
		if path != file {
			want = 0700
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Fatalf("%s permissions = %04o, want %04o", path, got, want)
		}
	}
	if err := Logout(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("session still exists after logout: %v", err)
	}
	if err := Logout(); err != nil {
		t.Fatalf("second logout: %v", err)
	}
}

func TestLogoutRefusesUnsafePath(t *testing.T) {
	for _, kind := range []string{"non-session file", "public file", "directory", "file symlink", "hard link", "public parent", "parent symlink", "ancestor symlink"} {
		t.Run(kind, func(t *testing.T) {
			base := t.TempDir()
			dir := filepath.Join(base, "private")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(dir, "session")
			target := filepath.Join(dir, "target")
			data := []byte("sdp_user_token=test")
			if kind == "non-session file" {
				data = []byte("sdp_user_token=x\n")
			}
			if err := os.WriteFile(target, data, 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "directory":
				if err := os.Mkdir(file, 0700); err != nil {
					t.Fatal(err)
				}
			case "file symlink":
				if err := os.Symlink("target", file); err != nil {
					t.Fatal(err)
				}
			case "hard link":
				if err := os.Link(target, file); err != nil {
					t.Fatal(err)
				}
			default:
				if err := os.WriteFile(file, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			path := file
			switch kind {
			case "public file":
				if err := os.Chmod(file, 0644); err != nil {
					t.Fatal(err)
				}
			case "public parent":
				if err := os.Chmod(dir, 0755); err != nil {
					t.Fatal(err)
				}
			case "parent symlink", "ancestor symlink":
				link := filepath.Join(base, "link")
				dest, name := dir, "session"
				if kind == "ancestor symlink" {
					dest, name = base, filepath.Join("private", name)
				}
				if err := os.Symlink(dest, link); err != nil {
					t.Fatal(err)
				}
				path = filepath.Join(link, name)
			}
			t.Setenv("HITSZ_WEBVPN_SESSION", path)
			if err := Logout(); err == nil {
				t.Fatal("unsafe logout succeeded")
			}
			if _, err := os.Lstat(file); err != nil {
				t.Fatalf("unsafe logout removed file: %v", err)
			}
		})
	}
}
