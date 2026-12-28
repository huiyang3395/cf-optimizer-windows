package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Node is a parsed share link. The Windows build parses, probes the
// endpoint, and rewrites the address to a chosen candidate IP while
// preserving SNI/Host — the daily workflow. Full in-tunnel speed testing
// (VLESS/VMess data plane) is phase 2 in docs/实施方案.md and is labelled
// as such in the UI instead of being faked.
type Node struct {
	Raw       string            `json:"raw"`
	Scheme    string            `json:"scheme"`
	Name      string            `json:"name"`
	Address   string            `json:"address"`
	Port      int               `json:"port"`
	SNI       string            `json:"sni,omitempty"`
	Host      string            `json:"host,omitempty"`
	Transport string            `json:"transport,omitempty"`
	Params    map[string]string `json:"params,omitempty"`
	ProbeMs   *float64          `json:"probeMs,omitempty"`
	ProbeErr  string            `json:"probeErr,omitempty"`
	TLSInfo   string            `json:"tlsInfo,omitempty"`
}

var nodeSchemes = []string{"vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "tuic", "socks5"}

func parseNodeLink(link string) (*Node, error) {
	link = strings.TrimSpace(link)
	lower := strings.ToLower(link)
	for _, s := range nodeSchemes {
		if strings.HasPrefix(lower, s+"://") {
			if s == "vmess" && !strings.Contains(link, "@") {
				return parseVMess(link)
			}
			return parseURLNode(link, s)
		}
	}
	return nil, fmt.Errorf("不支持的链接格式（支持 vless/vmess/trojan/ss/hysteria2/tuic/socks5）")
}

func parseURLNode(link, scheme string) (*Node, error) {
	u, err := url.Parse(link)
	if err != nil {
		return nil, err
	}
	// ss://base64(method:password@host:port) form
	if scheme == "ss" && u.Host == "" {
		body := strings.TrimPrefix(link, "ss://")
		if i := strings.Index(body, "#"); i >= 0 {
			body = body[:i]
		}
		if dec, err := b64decode(body); err == nil {
			return parseURLNode("ss://"+dec, scheme)
		}
	}
	port, _ := strconv.Atoi(u.Port())
	n := &Node{
		Raw: link, Scheme: scheme, Address: u.Hostname(), Port: port,
		Name: u.Fragment, Params: map[string]string{},
	}
	for k, v := range u.Query() {
		if len(v) > 0 {
			n.Params[k] = v[0]
		}
	}
	n.SNI = firstNonEmpty(n.Params["sni"], n.Params["peer"], n.Params["host"])
	n.Host = n.Params["host"]
	n.Transport = firstNonEmpty(n.Params["type"], n.Params["net"], "tcp")
	if n.Name == "" {
		n.Name = scheme + " " + n.Address
	}
	if n.Address == "" || n.Port == 0 {
		return nil, fmt.Errorf("链接里缺地址或端口")
	}
	return n, nil
}

func parseVMess(link string) (*Node, error) {
	body := strings.TrimPrefix(link, "vmess://")
	dec, err := b64decode(body)
	if err != nil {
		return nil, fmt.Errorf("vmess base64 解码失败")
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(dec), &m); err != nil {
		return nil, fmt.Errorf("vmess JSON 解析失败")
	}
	get := func(k string) string {
		if v, ok := m[k].(string); ok {
			return v
		}
		if v, ok := m[k].(float64); ok {
			return strconv.Itoa(int(v))
		}
		return ""
	}
	port, _ := strconv.Atoi(get("port"))
	n := &Node{
		Raw: link, Scheme: "vmess", Name: get("ps"), Address: get("add"), Port: port,
		SNI: firstNonEmpty(get("sni"), get("host")), Host: get("host"),
		Transport: firstNonEmpty(get("net"), "tcp"),
		Params:    map[string]string{"tls": get("tls"), "path": get("path"), "aid": get("aid")},
	}
	if n.Address == "" || n.Port == 0 {
		return nil, fmt.Errorf("vmess 链接缺 add/port")
	}
	return n, nil
}

func b64decode(s string) (string, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return string(b), nil
		}
	}
	return "", fmt.Errorf("base64 decode failed")
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}

// parseNodeInput accepts: one link, many links (one per line), or a
// subscription URL (fetched locally, base64 or plain). Node links never
// leave this machine except the subscription fetch itself.
func parseNodeInput(ctx context.Context, input string) ([]*Node, string, error) {
	input = strings.TrimSpace(input)
	if strings.HasPrefix(input, "http://") || strings.HasPrefix(input, "https://") {
		req, _ := http.NewRequestWithContext(ctx, "GET", input, nil)
		req.Header.Set("User-Agent", userAgent)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, "", fmt.Errorf("订阅拉取失败：%s", shortErr(err))
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		text := string(body)
		if dec, err := b64decode(strings.TrimSpace(text)); err == nil && strings.Contains(dec, "://") {
			text = dec
		}
		nodes, note := parseNodeLines(text)
		return nodes, "订阅拉取成功（HTTP " + strconv.Itoa(resp.StatusCode) + "）。" + note, nil
	}
	nodes, note := parseNodeLines(input)
	return nodes, note, nil
}

func parseNodeLines(text string) ([]*Node, string) {
	var nodes []*Node
	skipped := 0
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		n, err := parseNodeLink(line)
		if err != nil {
			skipped++
			continue
		}
		nodes = append(nodes, n)
	}
	note := fmt.Sprintf("解析出 %d 个节点", len(nodes))
	if skipped > 0 {
		note += fmt.Sprintf("，跳过 %d 行无法解析", skipped)
	}
	return nodes, note
}

// probeNode measures TCP (and TLS where applicable) to the node endpoint.
// It deliberately does not claim tunnel speed.
func probeNode(ctx context.Context, n *Node) {
	addr := net.JoinHostPort(n.Address, strconv.Itoa(n.Port))
	start := time.Now()
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		n.ProbeErr = shortErr(err)
		return
	}
	ms := round2(float64(time.Since(start).Microseconds()) / 1000)
	n.ProbeMs = &ms
	if n.SNI != "" || n.Params["security"] == "tls" || n.Params["tls"] == "tls" {
		sni := firstNonEmpty(n.SNI, n.Address)
		tconn := tls.Client(conn, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12})
		tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if err := tconn.HandshakeContext(tctx); err != nil {
			n.TLSInfo = "TLS 握手失败：" + shortErr(err)
		} else {
			n.TLSInfo = tlsVersionName(tconn.ConnectionState().Version) + "，SNI=" + sni
		}
		tconn.Close()
		return
	}
	conn.Close()
}

// replaceNodeAddress rewrites the node address to a candidate IP, keeping
// credentials, SNI, Host and transport untouched, and tags the name.
func replaceNodeAddress(n *Node, ip string, tag string) (string, error) {
	if n.Scheme == "vmess" && !strings.Contains(n.Raw, "@") {
		dec, err := b64decode(strings.TrimPrefix(n.Raw, "vmess://"))
		if err != nil {
			return "", err
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(dec), &m); err != nil {
			return "", err
		}
		m["add"] = ip
		if tag != "" {
			m["ps"] = fmt.Sprintf("%v %s", m["ps"], tag)
		}
		out, _ := json.Marshal(m)
		return "vmess://" + base64.StdEncoding.EncodeToString(out), nil
	}
	u, err := url.Parse(n.Raw)
	if err != nil {
		return "", err
	}
	u.Host = net.JoinHostPort(ip, strconv.Itoa(n.Port))
	if tag != "" {
		u.Fragment = strings.TrimSpace(u.Fragment + " " + tag)
	}
	return u.String(), nil
}
