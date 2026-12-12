package atrust

// QR login implements the HIT unified-identity QR flow against the aTrust CAS
// service. The SSO endpoints are the same ones used by the browser; terminal QR
// rendering is adapted from hitsz-srun-login (MIT).

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	idsHost    = "https://ids-hit-edu-cn-s.hitsz.edu.cn"
	idsLogin   = idsHost + "/authserver/login"
	qrBase     = idsHost + "/authserver/qrCode"
	atrustCAS  = "https://trust.hitsz.edu.cn:443/passport/v1/auth/cas?sfDomain=hitcas"
	atrustPort = "https://trust.hitsz.edu.cn"
)

var (
	qrForm  = regexp.MustCompile(`<form[^>]*id="qrLoginForm"[^>]*>([\s\S]*?)</form>`)
	hidden  = regexp.MustCompile(`<input[^>]*name="([^"]+)"[^>]*value="([^"]*)"`)
	mfaMark = regexp.MustCompile(`(?i)reauthloginview\.do|ismultifactor=true`)
)
var errMFA = errors.New("需要二次认证，请通过校方客户端完成认证")

func newBrowser() (*http.Client, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	return &http.Client{Jar: jar, Timeout: 30 * time.Second, Transport: &http.Transport{DisableCompression: true}}, nil
}

func qrGet(ctx context.Context, c *http.Client, referer, raw string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", raw, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Referer", referer)
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func stamp() string { return "ts=" + strconv.FormatInt(time.Now().UnixMilli(), 10) }

// loginQR runs the SSO QR flow and leaves the authenticated session in the
// client's cookie jar.
func loginQR(ctx context.Context, c *http.Client, out io.Writer) error {
	svc := idsLogin + "?service=" + url.QueryEscape(atrustCAS)
	page, err := qrGet(ctx, c, "", svc)
	if err != nil {
		return fmt.Errorf("读取统一身份认证页面失败: %w", err)
	}
	block := qrForm.FindSubmatch(page)
	if block == nil {
		return errors.New("未找到扫码登录表单，统一身份认证页面可能已变化")
	}
	form := url.Values{}
	for _, m := range hidden.FindAllSubmatch(block[1], -1) {
		form.Set(string(m[1]), string(m[2]))
	}
	if form.Get("execution") == "" {
		return errors.New("扫码登录表单缺少 execution")
	}

	token, err := qrGet(ctx, c, svc, qrBase+"/getToken?"+stamp())
	if err != nil {
		return fmt.Errorf("获取二维码失败: %w", err)
	}
	uuid := strings.TrimSpace(string(token))
	if uuid == "" {
		return errors.New("二维码凭据为空")
	}
	if err := showQR(ctx, c, svc, qrBase+"/getCode?"+stamp()+"&uuid="+url.QueryEscape(uuid), out); err != nil {
		return err
	}

	statusURL := qrBase + "/getStatus.htl?" + stamp() + "&uuid=" + url.QueryEscape(uuid)
	deadline := time.Now().Add(5 * time.Minute)
	scanned := false
	for {
		if time.Now().After(deadline) {
			return errors.New("等待扫码超时，请重新运行 login")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
		body, err := qrGet(ctx, c, svc, statusURL)
		if err != nil {
			return fmt.Errorf("查询扫码状态失败: %w", err)
		}
		switch strings.TrimSpace(string(body)) {
		case "2":
			if !scanned {
				fmt.Fprintln(out, "已扫码，请在手机上确认登录。")
				scanned = true
			}
		case "1":
			goto confirmed
		case "3":
			return errors.New("二维码已过期，请重新运行 login")
		case "0":
			if scanned {
				return errors.New("手机端取消了登录，请重新运行 login")
			}
		default:
			return errors.New("扫码状态响应异常")
		}
	}
confirmed:
	form.Set("uuid", uuid)
	submit := idsHost + "/authserver/login?display=qrLogin&service=" + url.QueryEscape(atrustCAS)
	callback, err := submitQR(ctx, c, submit, svc, form)
	if err != nil {
		return err
	}
	ticket, err := exchangeTicket(ctx, c, callback)
	if err != nil {
		return err
	}
	if err := finishSession(ctx, c, ticket); err != nil {
		return err
	}
	fmt.Fprintln(out, "安校通会话已建立。")
	return nil
}

// submitQR posts the confirmed QR form without following redirects, then walks
// the SSO redirects until CAS hands back the aTrust callback URL.
func submitQR(ctx context.Context, c *http.Client, submit, referer string, form url.Values) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, submit, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", idsHost)
	req.Header.Set("Referer", referer)
	stop := withoutRedirects(c)
	for range 8 {
		req.Header.Set("User-Agent", "Mozilla/5.0")
		resp, err := stop.Do(req)
		if err != nil {
			return "", errors.New("提交扫码登录失败")
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if readErr != nil {
			return "", errors.New("无法读取扫码响应")
		}
		if mfaMark.Match(body) || mfaMark.MatchString(resp.Header.Get("Location")) {
			return "", errMFA
		}
		if resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusSeeOther {
			return "", fmt.Errorf("扫码登录未完成（HTTP %d）", resp.StatusCode)
		}
		u, err := resp.Location()
		if err != nil || !secureURL(u) {
			return "", errors.New("统一身份认证跳转异常")
		}
		if u.Hostname() == "trust.hitsz.edu.cn" && u.Path == "/passport/v1/auth/cas" {
			return u.String(), nil
		}
		if u.Hostname() != req.URL.Hostname() {
			return "", errors.New("非预期的统一身份认证跳转")
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return "", errors.New("统一身份认证跳转地址无效")
		}
	}
	return "", errors.New("统一身份认证跳转次数过多")
}

// exchangeTicket redeems the CAS callback for the portal session ticket.
func exchangeTicket(ctx context.Context, c *http.Client, callback string) (string, error) {
	stop := withoutRedirects(c)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, callback, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := stop.Do(req)
	if err != nil {
		return "", errors.New("安校通凭据交换失败")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		return "", fmt.Errorf("安校通凭据交换返回 HTTP %d", resp.StatusCode)
	}
	loc, err := resp.Location()
	if err != nil {
		return "", err
	}
	return portalTicket(loc)
}

func portalTicket(loc *url.URL) (string, error) {
	if loc.Scheme != "https" || loc.Hostname() != "trust.hitsz.edu.cn" || (loc.Port() != "" && loc.Port() != "443") || loc.User != nil || loc.Path != "/portal/shortcut.html" {
		return "", errors.New("安校通凭据交换跳转异常")
	}
	var data struct {
		Ticket string `json:"ticket"`
	}
	if json.Unmarshal([]byte(loc.Query().Get("data")), &data) != nil || data.Ticket == "" {
		return "", errors.New("安校通回调缺少有效的会话票据")
	}
	return data.Ticket, nil
}

// finishSession follows the reference client's tail: authConfig (mod=1) gives
// the CSRF token, reportEnv binds the ticket to this device, authCheck accepts
// it and onlineInfo confirms the session.
func finishSession(ctx context.Context, c *http.Client, ticket string) error {
	shared := "clientType=SDPClient&platform=Linux&lang=en-US"
	cfg, err := jsonGet(ctx, c, atrustPort+"/passport/v1/public/authConfig?mod=1&"+shared, "")
	if err != nil {
		return fmt.Errorf("读取安校通配置失败: %w", err)
	}
	data, _ := cfg["data"].(map[string]any)
	csrf, _ := data["csrfToken"].(string)
	if csrf == "" {
		if sec, ok := data["security"].(map[string]any); ok {
			csrf, _ = sec["csrfToken"].(string)
		}
	}
	if csrf == "" {
		return errors.New("安校通未返回 CSRF 令牌")
	}
	device := strings.ToLower(hex.EncodeToString(randBytes(16)))
	payload := map[string]any{
		"ticket": ticket, "deviceId": device,
		"env": map[string]any{"endpoint": map[string]any{
			"device_id": device, "device": map[string]any{"type": "browser"}}},
	}
	body, _ := json.Marshal(payload)
	if err := jsonPost(ctx, c, atrustPort+"/controller/v1/public/reportEnv?"+shared, csrf, body); err != nil {
		return fmt.Errorf("安校通设备登记失败: %w", err)
	}
	if err := jsonExpectOK(ctx, c, atrustPort+"/passport/v1/auth/authCheck?"+shared, csrf); err != nil {
		return fmt.Errorf("安校通会话确认失败: %w", err)
	}
	if err := jsonExpectOK(ctx, c, atrustPort+"/passport/v1/user/onlineInfo?"+shared, csrf); err != nil {
		return fmt.Errorf("安校通在线状态确认失败: %w", err)
	}
	return nil
}

func jsonPost(ctx context.Context, c *http.Client, raw, csrf string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, raw, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Content-Type", "application/json;charset=utf-8")
	req.Header.Set("x-csrf-token", csrf)
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return checkRegistration(resp)
}

func checkRegistration(resp *http.Response) error {
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var out struct {
		Code *int `json:"code"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("HTTP 200，响应为空")
		}
		return fmt.Errorf("HTTP 200，登记响应格式异常（Content-Type: %.64s）", resp.Header.Get("Content-Type"))
	}
	if out.Code == nil {
		return errors.New("登记响应缺少 code")
	}
	if *out.Code != 0 {
		return fmt.Errorf("code %d", *out.Code)
	}
	return nil
}

func jsonExpectOK(ctx context.Context, c *http.Client, raw, csrf string) error {
	out, err := jsonGet(ctx, c, raw, csrf)
	if err != nil {
		return err
	}
	if code, _ := out["code"].(float64); code != 0 {
		return fmt.Errorf("code %v", out["code"])
	}
	return nil
}

func jsonGet(ctx context.Context, c *http.Client, raw, csrf string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	if csrf != "" {
		req.Header.Set("x-csrf-token", csrf)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var out map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, errors.New("响应不是 JSON")
	}
	return out, nil
}

func showQR(ctx context.Context, c *http.Client, referer, imageURL string, out io.Writer) error {
	data, err := qrGetImage(ctx, c, referer, imageURL)
	if err != nil {
		return fmt.Errorf("下载登录二维码失败: %w", err)
	}
	text, err := terminalQR(data)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "请用哈工大 APP 扫码并确认登录：\n%s等待扫码…\n", text)
	return nil
}

func qrGetImage(ctx context.Context, c *http.Client, referer, raw string) ([]byte, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", raw, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Referer", referer)
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

func terminalQR(data []byte) (string, error) {
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width > 2048 || cfg.Height > 2048 {
		return "", errors.New("登录二维码不是有效 PNG")
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		return "", errors.New("无法解码登录二维码")
	}
	modules := qrModules(img)
	if modules == nil {
		return "", errors.New("无法从图片中识别二维码")
	}
	return renderQR(modules), nil
}

func qrModules(img image.Image) [][]bool {
	dark := func(x, y int) bool {
		r, g, b, a := img.At(x, y).RGBA()
		return (299*r+587*g+114*b)/1000+(65535-a) < 16384
	}
	bounds := img.Bounds()
	var code image.Rectangle
	for y := bounds.Min.Y; y < bounds.Max.Y; y++ {
		for x := bounds.Min.X; x < bounds.Max.X; x++ {
			if dark(x, y) {
				code = code.Union(image.Rect(x, y, x+1, y+1))
			}
		}
	}
	for size := 21; size <= 177 && size <= code.Dx() && size <= code.Dy(); size += 4 {
		sample := func(x, y int) bool {
			return dark(code.Min.X+(2*x+1)*code.Dx()/(2*size), code.Min.Y+(2*y+1)*code.Dy()/(2*size))
		}
		if !qrPatterns(size, sample) {
			continue
		}
		modules := make([][]bool, size)
		for y := range modules {
			modules[y] = make([]bool, size)
			for x := range modules[y] {
				modules[y][x] = sample(x, y)
			}
		}
		return modules
	}
	return nil
}

func qrPatterns(size int, sample func(x, y int) bool) bool {
	for _, corner := range [][2]int{{0, 0}, {size - 7, 0}, {0, size - 7}} {
		for y := 0; y < 7; y++ {
			for x := 0; x < 7; x++ {
				want := x == 0 || x == 6 || y == 0 || y == 6 || (x >= 2 && x <= 4 && y >= 2 && y <= 4)
				if sample(corner[0]+x, corner[1]+y) != want {
					return false
				}
			}
		}
	}
	for i := 8; i < size-8; i++ {
		want := i%2 == 0
		if sample(i, 6) != want || sample(6, i) != want {
			return false
		}
	}
	return true
}

func renderQR(modules [][]bool) string {
	const quiet = 4
	size := len(modules)
	dark := func(x, y int) bool { return x >= 0 && x < size && y >= 0 && y < size && modules[y][x] }
	var b strings.Builder
	for y := -quiet; y < size+quiet; y += 2 {
		b.WriteString("\x1b[30;47m")
		for x := -quiet; x < size+quiet; x++ {
			switch {
			case dark(x, y) && dark(x, y+1):
				b.WriteRune('█')
			case dark(x, y):
				b.WriteRune('▀')
			case dark(x, y+1):
				b.WriteRune('▄')
			default:
				b.WriteByte(' ')
			}
		}
		b.WriteString("\x1b[0m\n")
	}
	return b.String()
}
