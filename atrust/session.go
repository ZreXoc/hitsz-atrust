// Package atrust manages a local HITSZ WebVPN session after interactive QR login.
package atrust

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"hitsz-atrust/webvpn"
)

var loginRequired = errors.New("请运行 hitsz-atrust login 登录安校通")
var sessionPattern = regexp.MustCompile(`^sdp_user_token=[A-Za-z0-9._~+/=%-]{1,1000}$`)

// SessionPath resolves the configured path without touching the filesystem.
func SessionPath() (string, error) {
	file := os.Getenv("HITSZ_WEBVPN_SESSION")
	if file == "" {
		base := os.Getenv("XDG_STATE_HOME")
		if !filepath.IsAbs(base) {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", err
			}
			base = filepath.Join(home, ".local/state")
		}
		file = filepath.Join(base, "hitsz-atrust", "session")
	}
	if !filepath.IsAbs(file) || filepath.Clean(file) != file ||
		filepath.Dir(file) == "/" || strings.ContainsAny(file, "\x00\r\n") {
		return "", errors.New("会话路径必须是规范的绝对文件路径，且位于私有目录内")
	}
	return file, nil
}

// Open each directory relative to its already-open parent rather than
// traversing a path that can be redirected through a symlink.
func openDir(path string, create bool) (*os.Root, error) {
	if path == "/" {
		return os.OpenRoot(path)
	}
	parent, err := openDir(filepath.Dir(path), create)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	name := filepath.Base(path)
	info, err := parent.Lstat(name)
	if errors.Is(err, os.ErrNotExist) && create {
		if err := parent.Mkdir(name, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		info, err = parent.Lstat(name)
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("会话路径不允许符号链接或非目录: %s", path)
	}
	dir, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	now, err := dir.Stat(".")
	if err != nil {
		dir.Close()
		return nil, err
	}
	if !os.SameFile(info, now) {
		dir.Close()
		return nil, fmt.Errorf("会话目录已变化: %s", path)
	}
	return dir, nil
}

func openSession(create bool) (*os.Root, string, error) {
	file, err := SessionPath()
	if err != nil {
		return nil, "", err
	}
	path := filepath.Dir(file)
	dir, err := openDir(path, create)
	if err != nil {
		return nil, "", err
	}
	info, err := dir.Stat(".")
	if err == nil && (info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid())) {
		err = fmt.Errorf("需要本人所有的私有目录 (0700): %s", path)
	}
	if err != nil {
		dir.Close()
		return nil, "", err
	}
	return dir, filepath.Base(file), nil
}

func load(dir *os.Root, name string) (string, error) {
	entry, err := dir.Lstat(name)
	if err != nil {
		return "", err
	}
	if !entry.Mode().IsRegular() {
		return "", errors.New("会话文件必须是普通文件，不能是符号链接")
	}
	f, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	stat := info.Sys().(*syscall.Stat_t)
	if !os.SameFile(entry, info) || info.Mode().Perm() != 0600 || stat.Uid != uint32(os.Getuid()) || stat.Nlink != 1 {
		return "", errors.New("会话文件必须是本人所有、没有硬链接的 0600 普通文件")
	}
	data, err := io.ReadAll(io.LimitReader(f, 1024))
	if err != nil {
		return "", err
	}
	if !sessionPattern.Match(data) {
		return "", errors.New("安校通会话文件格式无效")
	}
	return string(data), nil
}

func save(dir *os.Root, name, header string) error {
	if !sessionPattern.MatchString(header) {
		return loginRequired
	}
	if _, err := load(dir, name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp := ".webvpn-" + rand.Text()
	f, err := dir.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer dir.Remove(tmp)
	_, err = f.WriteString(header)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return dir.Rename(tmp, name)
}

func withoutRedirects(c *http.Client) *http.Client {
	return &http.Client{Jar: c.Jar, Transport: c.Transport, Timeout: c.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func secureURL(u *url.URL) bool {
	return u.Scheme == "https" && u.User == nil && (u.Port() == "" || u.Port() == "443")
}

// A HEAD request to a fixed public resource checks gateway access without fetching a package.
const probe = "https://www-python-org-s.hitsz.edu.cn/robots.txt"

func check(ctx context.Context, header string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, probe, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Cookie", header)
	client := withoutRedirects(&http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 15 * time.Second})
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("WebVPN 探测失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == 200 {
		return nil
	}
	if loc, err := resp.Location(); err == nil && loc.Hostname() == "trust.hitsz.edu.cn" {
		return loginRequired
	}
	if resp.StatusCode == 401 {
		return loginRequired
	}
	return fmt.Errorf("WebVPN 探测返回 HTTP %d，无法确认会话状态", resp.StatusCode)
}

// Status checks the saved authorization without starting a login.
func Status(ctx context.Context) error {
	header, err := savedHeader()
	if err != nil {
		return err
	}
	return check(ctx, header)
}

// TestURL prints the resolved target and checks the first WebVPN response.
func TestURL(ctx context.Context, out io.Writer, raw string) error {
	return testURL(ctx, out, raw, &http.Transport{DisableKeepAlives: true})
}

func testURL(ctx context.Context, out io.Writer, raw string, transport http.RoundTripper) error {
	target, err := webvpn.Resolve(raw)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "WebVPN:", target)
	header, err := savedHeader()
	if err != nil && !errors.Is(err, loginRequired) {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	if header != "" {
		req.Header.Set("Cookie", header)
	}
	client := withoutRedirects(&http.Client{Transport: transport, Timeout: 15 * time.Second})
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	code := resp.StatusCode
	if code >= 200 && code < 300 {
		fmt.Fprintf(out, "HTTP %d\n", code)
		return nil
	}
	status := fmt.Sprintf("HTTP %d %s", code, http.StatusText(code))
	if code >= 300 && code < 400 {
		if loc, err := resp.Location(); err == nil {
			status += " → " + loc.Hostname()
			if strings.EqualFold(loc.Hostname(), "trust.hitsz.edu.cn") {
				return fmt.Errorf("%s\n%w", status, loginRequired)
			}
		}
	}
	if header == "" && (code == 401 || code == 403) {
		return fmt.Errorf("%s\n%w", status, loginRequired)
	}
	return errors.New(status)
}

func savedHeader() (string, error) {
	dir, name, err := openSession(false)
	if errors.Is(err, os.ErrNotExist) {
		return "", loginRequired
	}
	if err != nil {
		return "", err
	}
	defer dir.Close()
	header, err := load(dir, name)
	if errors.Is(err, os.ErrNotExist) {
		return "", loginRequired
	}
	return header, err
}

// Login preserves the old session until the new authorization passes verification.
func Login(ctx context.Context, out io.Writer, force bool) error {
	dir, name, err := openSession(true)
	if err != nil {
		return err
	}
	defer dir.Close()
	header, err := load(dir, name)
	switch {
	case err == nil && !force:
		if err := check(ctx, header); !errors.Is(err, loginRequired) {
			return err
		}
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return err
	}
	c, err := newBrowser()
	if err != nil {
		return err
	}
	defer c.CloseIdleConnections()
	if err := loginQR(ctx, c, out); err != nil {
		return err
	}
	header, err = gatewaySession(ctx, c)
	if err != nil {
		return err
	}
	if err := check(ctx, header); err != nil {
		return fmt.Errorf("新会话验证失败，未覆盖旧会话: %w", err)
	}
	return save(dir, name, header)
}

func gatewaySession(ctx context.Context, c *http.Client) (string, error) {
	target, _ := url.Parse(probe)
	u := target
	client := withoutRedirects(c)
	for range 8 {
		if !secureURL(u) || (u.Hostname() != target.Hostname() && u.Hostname() != "trust.hitsz.edu.cn") {
			return "", errors.New("非预期的 WebVPN 跳转")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return "", errors.New("网关地址无效")
		}
		req.Header.Set("User-Agent", "Mozilla/5.0")
		req.Header.Set("Referer", probe)
		resp, err := client.Do(req)
		if err != nil {
			return "", errors.New("无法连接 WebVPN 网关")
		}
		resp.Body.Close()
		for _, cookie := range c.Jar.Cookies(target) {
			if cookie.Name == "sdp_user_token" && cookie.Value != "" {
				return cookie.String(), nil
			}
		}
		if resp.StatusCode == 200 && u.Hostname() == "trust.hitsz.edu.cn" && u.Path == "/portal/shortcut.html" && u.Query().Get("t") != "" {
			u, _ = url.Parse(atrustPort + "/controller/v1/public/verify?t=" + url.QueryEscape(u.Query().Get("t")))
			continue
		}
		if resp.StatusCode == 200 {
			break
		}
		u, err = resp.Location()
		if err != nil {
			return "", fmt.Errorf("WebVPN 网关返回 HTTP %d", resp.StatusCode)
		}
	}
	return "", errors.New("安校通未授予 WebVPN 会话")
}

// Logout deletes local state only.
func Logout() error {
	dir, name, err := openSession(false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer dir.Close()
	if _, err := load(dir, name); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	err = dir.Remove(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
