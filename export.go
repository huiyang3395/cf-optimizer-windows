package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Exports. Every format carries its basis: txt keeps the original
// "IP:port#COLO speed" shape, csv/json carry the full evidence columns.
func exportResults(format string, results []*Result, sni string) (string, string, string) {
	usable := filterResults(results, func(r *Result) bool { return r.Connectable })
	sortResults(usable)
	stamp := time.Now().Format("20060102-150405")
	switch format {
	case "csv":
		return exportCSV(usable), "cf-optimizer-" + stamp + ".csv", "text/csv; charset=utf-8"
	case "json":
		b, _ := json.MarshalIndent(map[string]any{
			"exportedAt": time.Now(), "tool": "CFOptimizer Windows " + version,
			"note":    "每条结果含 evidence：探测方法、原始样本、trace 原文、测速源与分片",
			"results": usable,
		}, "", "  ")
		return string(b), "cf-optimizer-" + stamp + ".json", "application/json"
	case "clash":
		return exportClash(usable, sni), "cf-optimizer-" + stamp + ".yaml", "text/yaml; charset=utf-8"
	case "singbox":
		return exportSingBox(usable, sni), "cf-optimizer-" + stamp + ".json", "application/json"
	default: // txt
		var lines []string
		lines = append(lines, fmt.Sprintf("# CFOptimizer Windows %s 导出 %s", version, time.Now().Format("2006-01-02 15:04:05")))
		lines = append(lines, "# 格式 IP:端口#机房 速度；速度为本机实测（精测优先），未测速不编造")
		for _, r := range usable {
			line := r.Address()
			if r.Colo != "" {
				line += "#" + r.Colo
			}
			if r.DownloadMBps != nil {
				line += fmt.Sprintf(" %.2fMB/s", *r.DownloadMBps)
			}
			lines = append(lines, line)
		}
		return strings.Join(lines, "\n") + "\n", "cf-optimizer-" + stamp + ".txt", "text/plain; charset=utf-8"
	}
}

func exportCSV(results []*Result) string {
	var sb strings.Builder
	sb.WriteString("\ufeff") // Excel-friendly BOM
	w := csv.NewWriter(&sb)
	w.Write([]string{"IP", "端口", "TLS", "来源", "延迟中位数(ms)", "延迟样本(ms)", "抖动(ms)", "丢包(%)",
		"机房", "地区", "HTTP状态", "CF-Ray", "TLS版本", "下载速度MB/s(EWMA)", "下载平均MB/s", "峰值MB/s",
		"测速阶段", "测速源", "实收字节", "测速耗时(s)", "上传MB/s", "综合分", "分数构成", "测试时间", "证据方法"})
	for _, r := range results {
		samples := make([]string, len(r.SamplesMs))
		for i, s := range r.SamplesMs {
			samples[i] = strconv.FormatFloat(s, 'f', 2, 64)
		}
		parts := []string{}
		keys := []string{"speed", "latency", "stability"}
		sort.Strings(keys)
		for _, k := range keys {
			if v, ok := r.ScoreParts[k]; ok {
				parts = append(parts, fmt.Sprintf("%s=%.1f", k, v))
			}
		}
		w.Write([]string{
			r.IP, strconv.Itoa(r.Port), boolText(r.TLS), r.Source,
			fptr(r.LatencyMs), strings.Join(samples, "/"), fptr(r.JitterMs),
			strconv.FormatFloat(r.LossPercent, 'f', 1, 64),
			r.Colo, r.Loc, strconv.Itoa(r.HTTPStatus), r.CFRay, r.TLSVersion,
			fptr(r.DownloadMBps), fptr(r.DownloadAvg), fptr(r.PeakMBps),
			r.SpeedStage, r.SpeedSource,
			strconv.FormatInt(r.Evidence.DownloadBytes, 10),
			strconv.FormatFloat(r.Evidence.DownloadSecs, 'f', 2, 64),
			fptr(r.UploadMBps),
			strconv.FormatFloat(r.Score, 'f', 1, 64),
			strings.Join(parts, " "),
			r.TestedAt.Format("2006-01-02 15:04:05"),
			strings.Join(r.Evidence.Method, "；"),
		})
	}
	w.Flush()
	return sb.String()
}

func exportClash(results []*Result, sni string) string {
	if sni == "" {
		sni = "speed.cloudflare.com"
	}
	var sb strings.Builder
	sb.WriteString("# CFOptimizer Windows 导出：把下面 proxies 并入你的 Clash 配置，uuid/ws-opts 换成你自己的节点参数\n")
	sb.WriteString("proxies:\n")
	for i, r := range results {
		name := fmt.Sprintf("CF-%s-%d", firstNonEmpty(r.Colo, "IP"), i+1)
		if r.DownloadMBps != nil {
			name += fmt.Sprintf("-%.1fMBps", *r.DownloadMBps)
		}
		fmt.Fprintf(&sb, "  - name: %s\n    type: vless\n    server: %s\n    port: %d\n    uuid: 你的UUID\n    network: ws\n    tls: %v\n    servername: %s\n    ws-opts:\n      path: /你的路径\n      headers:\n        Host: %s\n",
			name, r.IP, r.Port, r.TLS, sni, sni)
	}
	return sb.String()
}

func exportSingBox(results []*Result, sni string) string {
	if sni == "" {
		sni = "speed.cloudflare.com"
	}
	type outbound struct {
		Type       string         `json:"type"`
		Tag        string         `json:"tag"`
		Server     string         `json:"server"`
		ServerPort int            `json:"server_port"`
		UUID       string         `json:"uuid"`
		TLS        map[string]any `json:"tls,omitempty"`
		Transport  map[string]any `json:"transport"`
	}
	var outs []outbound
	for i, r := range results {
		o := outbound{
			Type: "vless", Tag: fmt.Sprintf("CF-%s-%d", firstNonEmpty(r.Colo, "IP"), i+1),
			Server: r.IP, ServerPort: r.Port, UUID: "你的UUID",
			Transport: map[string]any{"type": "ws", "path": "/你的路径",
				"headers": map[string]string{"Host": sni}},
		}
		if r.TLS {
			o.TLS = map[string]any{"enabled": true, "server_name": sni}
		}
		outs = append(outs, o)
	}
	b, _ := json.MarshalIndent(map[string]any{
		"_note":     "把 outbounds 并入 sing-box 配置，uuid/path 换成你自己的节点参数",
		"outbounds": outs,
	}, "", "  ")
	return string(b)
}

func boolText(b bool) string {
	if b {
		return "是"
	}
	return "否"
}

func fptr(p *float64) string {
	if p == nil {
		return ""
	}
	return strconv.FormatFloat(*p, 'f', 2, 64)
}
