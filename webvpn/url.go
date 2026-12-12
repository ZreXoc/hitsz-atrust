package webvpn

import (
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// URL maps an HTTP(S) URL or bare hostname to its HTTPS WebVPN URL.
func URL(raw string) (string, error) {
	u, err := mappedURL(raw)
	if err != nil {
		return "", err
	}
	// net/url drops an explicitly empty fragment when serializing.
	if u.Fragment == "" && strings.HasSuffix(raw, "#") {
		return u.String() + "#", nil
	}
	return u.String(), nil
}

// Host returns only the mapped WebVPN hostname. Bare hostnames default to HTTPS.
func Host(raw string) (string, error) {
	u, err := mappedURL(raw)
	if err != nil {
		return "", err
	}
	return u.Host, nil
}

const domain = ".hitsz.edu.cn"

var gatewayLabel = regexp.MustCompile(`^[a-z0-9]+(-{1,2}[a-z0-9]+)+$`)

// Resolve accepts either an origin or an HTTPS WebVPN link.
func Resolve(raw string) (string, error) {
	u, err := parse(raw)
	if err != nil {
		return "", err
	}
	label, gateway := strings.CutSuffix(strings.ToLower(u.Host), domain)
	if u.Scheme == "https" && gateway && len(label) <= 63 && gatewayLabel.MatchString(label) {
		return u.String(), nil
	}
	u, err = mapOrigin(u)
	if err != nil {
		return "", err
	}
	return u.String(), nil
}

func parse(raw string) (*url.URL, error) {
	prefix, _, explicitScheme := strings.Cut(raw, "://")
	if !explicitScheme || strings.ContainsAny(prefix, "/?#") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("invalid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("URL scheme must be http or https")
	}
	if u.User != nil {
		return nil, errors.New("URL user information is not supported")
	}
	if strings.HasPrefix(u.Host, "[") {
		return nil, errors.New("bracketed hosts are not supported")
	}

	return u, nil
}

func mappedURL(raw string) (*url.URL, error) {
	u, err := parse(raw)
	if err != nil {
		return nil, err
	}
	return mapOrigin(u)
}

func mapOrigin(u *url.URL) (*url.URL, error) {
	host, port, hasPort := strings.Cut(u.Host, ":")
	if hasPort {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return nil, errors.New("invalid URL port")
		}
	}
	size := len(host) + strings.Count(host, "-")
	if hasPort {
		size += len(port) + len("--p")
	}
	secure := u.Scheme == "https"
	if secure {
		size += len("-s")
	}
	if size > 63 {
		return nil, errors.New("mapped hostname label exceeds 63 bytes")
	}

	var mapped strings.Builder
	mapped.Grow(size + len(domain))
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || label[0] == '-' || label[len(label)-1] == '-' {
			return nil, errors.New("invalid URL hostname")
		}
		if mapped.Len() > 0 {
			mapped.WriteByte('-')
		}
		for i := range len(label) {
			c := label[i]
			switch {
			case c == '-':
				mapped.WriteString("--")
			case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
				mapped.WriteByte(c)
			default:
				return nil, errors.New("invalid URL hostname")
			}
		}
	}
	if hasPort {
		mapped.WriteByte('-')
		mapped.WriteString(port)
		mapped.WriteString("-p")
	}
	if secure {
		mapped.WriteString("-s")
	}
	mapped.WriteString(domain)
	u.Scheme, u.Host = "https", mapped.String()
	return u, nil
}
