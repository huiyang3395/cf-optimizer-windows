package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Carrier detection with evidence: every source tried is listed with its
// raw answer or its failure, and the verdict says which source decided.
// ASN tables are the public ones the original app used.
var asnCarrier = map[int]string{
	9808: "移动", 56040: "移动", 56041: "移动", 56042: "移动", 56043: "移动", 24445: "移动",
	4134: "电信", 23724: "电信", 36678: "电信", 4812: "电信", 23650: "电信",
	4837: "联通", 4808: "联通", 17622: "联通", 17621: "联通", 17816: "联通", 9929: "联通",
	9394: "铁通", 24444: "铁通",
}

func carrierFromASNOrg(asn int, org string) string {
	if c, ok := asnCarrier[asn]; ok {
		return c
	}
	o := strings.ToLower(org)
	switch {
	case strings.Contains(o, "china mobile") || strings.Contains(o, "cmcc") || strings.Contains(org, "中国移动"):
		return "移动"
	case strings.Contains(o, "china telecom") || strings.Contains(o, "chinanet") || strings.Contains(org, "中国电信"):
		return "电信"
	case strings.Contains(o, "china unicom") || strings.Contains(o, "unicom") || strings.Contains(org, "中国联通"):
		return "联通"
	case strings.Contains(o, "cloudflare"):
		return "Cloudflare 出口（开着代理/VPN 时测到的是代理，不是你的宽带）"
	}
	return ""
}

type CarrierSource struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

type CarrierInfo struct {
	IP        string          `json:"ip,omitempty"`
	Carrier   string          `json:"carrier,omitempty"`
	ASN       int             `json:"asn,omitempty"`
	Org       string          `json:"org,omitempty"`
	Location  string          `json:"location,omitempty"`
	Colo      string          `json:"colo,omitempty"`
	DecidedBy string          `json:"decidedBy,omitempty"`
	Sources   []CarrierSource `json:"sources"`
	Advice    string          `json:"advice"`
	At        time.Time       `json:"at"`
}

func detectCarrier(ctx context.Context) CarrierInfo {
	info := CarrierInfo{At: time.Now()}
	client := &http.Client{Timeout: 6 * time.Second}
	get := func(url string) (string, error) {
		req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
		req.Header.Set("User-Agent", userAgent)
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
		if resp.StatusCode != 200 {
			return "", fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return string(b), nil
	}

	// 1) Cloudflare trace: exit IP + colo + loc.
	if body, err := get("https://speed.cloudflare.com/cdn-cgi/trace"); err == nil {
		tr := parseTrace(body)
		info.IP = tr["ip"]
		info.Colo = tr["colo"]
		info.Sources = append(info.Sources, CarrierSource{"Cloudflare trace", true,
			fmt.Sprintf("ip=%s colo=%s loc=%s", tr["ip"], tr["colo"], tr["loc"])})
	} else {
		info.Sources = append(info.Sources, CarrierSource{"Cloudflare trace", false, shortErr(err)})
	}

	// 2) ip-api: ASN + org + location in one shot.
	if body, err := get("http://ip-api.com/json/?fields=status,country,regionName,city,isp,org,as,query"); err == nil {
		var m map[string]any
		json.Unmarshal([]byte(body), &m)
		asStr, _ := m["as"].(string)
		org, _ := m["org"].(string)
		isp, _ := m["isp"].(string)
		asn := parseASN(asStr)
		if info.IP == "" {
			info.IP, _ = m["query"].(string)
		}
		info.ASN = asn
		info.Org = firstNonEmpty(org, isp)
		info.Location = strings.TrimSpace(fmt.Sprintf("%v %v %v", m["country"], m["regionName"], m["city"]))
		info.Sources = append(info.Sources, CarrierSource{"ip-api.com", true,
			fmt.Sprintf("as=%s org=%s isp=%s", asStr, org, isp)})
		if c := carrierFromASNOrg(asn, info.Org+" "+isp); c != "" && info.Carrier == "" {
			info.Carrier = c
			info.DecidedBy = "ip-api.com 的 ASN/组织名"
		}
	} else {
		info.Sources = append(info.Sources, CarrierSource{"ip-api.com", false, shortErr(err)})
	}

	// 3) ipwho.is as cross-check.
	if body, err := get("https://ipwho.is/"); err == nil {
		var m map[string]any
		json.Unmarshal([]byte(body), &m)
		conn, _ := m["connection"].(map[string]any)
		asn := 0
		org := ""
		if conn != nil {
			if v, ok := conn["asn"].(float64); ok {
				asn = int(v)
			}
			org, _ = conn["org"].(string)
		}
		info.Sources = append(info.Sources, CarrierSource{"ipwho.is", true,
			fmt.Sprintf("asn=%d org=%s city=%v", asn, org, m["city"])})
		if c := carrierFromASNOrg(asn, org); c != "" && info.Carrier == "" {
			info.Carrier = c
			info.DecidedBy = "ipwho.is 的 ASN/组织名"
			if info.ASN == 0 {
				info.ASN = asn
			}
			if info.Org == "" {
				info.Org = org
			}
		}
	} else {
		info.Sources = append(info.Sources, CarrierSource{"ipwho.is", false, shortErr(err)})
	}

	switch info.Carrier {
	case "移动":
		info.Advice = "扫描时运营商选「移动」，测速源自动优先 cf.090227.xyz。"
	case "电信", "联通":
		info.Advice = "扫描时运营商选「" + info.Carrier + "」，测速源自动优先 speed.cloudflare.com。"
	case "":
		info.Advice = "没识别出运营商：扫描时选「自动」即可，或手动选你宽带的运营商。关掉代理/VPN 再测一次更准。"
	default:
		info.Advice = "当前出口经代理，识别结果不是你的宽带。关掉代理/VPN 后重新检测；扫描本身也应在直连下进行，结果才代表你的线路。"
	}
	return info
}

func parseASN(s string) int {
	s = strings.TrimSpace(strings.TrimPrefix(strings.ToUpper(s), "AS"))
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	n, _ := strconv.Atoi(s[:end])
	return n
}
