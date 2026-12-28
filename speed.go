package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Speed endpoints, same public sources the original app used, chosen by
// carrier because routing differs per ISP. Every result records which
// host/path actually served the bytes.
type speedEndpoint struct {
	Label string
	Host  string
	Path  string // may contain %d for byte count
	TLS   bool
}

func speedEndpoints(opts ScanOptions) []speedEndpoint {
	cloudflare := speedEndpoint{"speed.cloudflare.com", "speed.cloudflare.com", "/__down?bytes=%d", true}
	cf090227 := speedEndpoint{"cf.090227.xyz", "cf.090227.xyz", "/__down?bytes=%d", true}
	okl := speedEndpoint{"speed.okl.abrdns.com", "speed.okl.abrdns.com", "/__down?bytes=%d", true}
	switch opts.SpeedSource {
	case "cloudflare":
		return []speedEndpoint{cloudflare, okl}
	case "cf090227":
		return []speedEndpoint{cf090227, okl}
	case "okl":
		return []speedEndpoint{okl, cloudflare}
	case "custom":
		if ep, ok := parseCustomSpeed(opts.CustomSpeed); ok {
			return []speedEndpoint{ep}
		}
		return []speedEndpoint{cloudflare}
	default: // auto by carrier
		if opts.Carrier == "cm" {
			return []speedEndpoint{cf090227, okl, cloudflare}
		}
		return []speedEndpoint{cloudflare, okl, cf090227}
	}
}

func parseCustomSpeed(text string) (speedEndpoint, bool) {
	u, err := url.Parse(strings.TrimSpace(text))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return speedEndpoint{}, false
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	return speedEndpoint{"自定义 " + u.Host, u.Hostname(), path, u.Scheme == "https"}, true
}

// applySpeed downloads through the candidate IP for `secs` seconds and
// records slice samples every 250ms. The headline number is the EWMA of
// slices after the first (warm-up) slice; avg and peak are kept alongside
// so the three can be cross-checked.
func applySpeed(ctx context.Context, r *Result, opts ScanOptions, secs float64, stage string) {
	r.Stage = "speed"
	var lastErr string
	for _, ep := range speedEndpoints(opts) {
		ok := downloadOnce(ctx, r, ep, secs, stage)
		if ok {
			r.computeScore()
			return
		}
		lastErr = r.Error
		r.Evidence.Notes = append(r.Evidence.Notes,
			fmt.Sprintf("测速源 %s 失败（%s），换下一个", ep.Label, lastErr))
	}
	r.Error = "下载测速失败：" + lastErr
	r.computeScore()
}

func downloadOnce(ctx context.Context, r *Result, ep speedEndpoint, secs float64, stage string) bool {
	path := ep.Path
	if strings.Contains(path, "%d") {
		path = fmt.Sprintf(path, 200<<20) // ask for plenty; we stop by time
	}
	scheme := "https"
	if !ep.TLS || !r.TLS {
		scheme = "http"
	}
	useTLS := scheme == "https"
	client := dialIPClient(r.IP, r.Port, ep.Host, useTLS, 5*time.Second)
	reqCtx, cancel := context.WithTimeout(ctx, time.Duration(secs*1000+8000)*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(reqCtx, "GET", scheme+"://"+ep.Host+path, nil)
	req.Header.Set("User-Agent", userAgent)
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		r.Error = shortErr(err)
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		r.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return false
	}
	deadline := start.Add(time.Duration(secs * float64(time.Second)))
	buf := make([]byte, 64<<10)
	var total int64
	var samples []SpeedSample
	lastMark := start
	var lastBytes int64
	for time.Now().Before(deadline) {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			total += int64(n)
		}
		now := time.Now()
		if now.Sub(lastMark) >= 250*time.Millisecond {
			dt := now.Sub(lastMark).Seconds()
			mbps := float64(total-lastBytes) / dt / 1e6
			samples = append(samples, SpeedSample{
				AtMs:  now.Sub(start).Milliseconds(),
				Bytes: total,
				MBps:  round2(mbps),
			})
			lastMark = now
			lastBytes = total
		}
		if rerr != nil {
			break
		}
	}
	elapsed := time.Since(start).Seconds()
	if total == 0 || elapsed <= 0 {
		r.Error = "下载 0 字节"
		return false
	}
	avg := float64(total) / elapsed / 1e6
	peak := 0.0
	ewma := 0.0
	used := 0
	for i, s := range samples {
		if s.MBps > peak {
			peak = s.MBps
		}
		if i == 0 && len(samples) > 2 {
			continue // warm-up slice: TCP slow-start, not steady state
		}
		if used == 0 {
			ewma = s.MBps
		} else {
			ewma = 0.4*s.MBps + 0.6*ewma
		}
		used++
	}
	if used == 0 {
		ewma = avg
	}
	ewma = round2(ewma)
	avgR := round2(avg)
	peakR := round2(peak)
	r.DownloadMBps = &ewma
	r.DownloadAvg = &avgR
	r.PeakMBps = &peakR
	r.SpeedSamples = samples
	r.SpeedSource = ep.Label
	r.SpeedStage = stage
	r.Error = ""
	r.Stage = "done"
	r.Evidence.SpeedHost = ep.Host
	r.Evidence.SpeedPath = path
	r.Evidence.DownloadBytes = total
	r.Evidence.DownloadSecs = round2(elapsed)
	r.Evidence.Method = append(r.Evidence.Method, fmt.Sprintf(
		"下载测速（%s）：直连 %s，SNI/Host=%s，GET %s，实收 %d 字节 / %.2fs；头条速度=分片 EWMA（去首片），平均=%.2f，峰值=%.2f MB/s",
		stage, r.Address(), ep.Host, path, total, elapsed, avg, peak))
	return true
}

// applyUpload posts 2MB to speed.cloudflare.com/__up through the IP.
func applyUpload(ctx context.Context, r *Result, opts ScanOptions) {
	host := "speed.cloudflare.com"
	scheme := "https"
	if !r.TLS {
		scheme = "http"
	}
	client := dialIPClient(r.IP, r.Port, host, r.TLS, 5*time.Second)
	payload := make([]byte, 2<<20)
	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(reqCtx, "POST", scheme+"://"+host+"/__up",
		strings.NewReader(string(payload)))
	req.Header.Set("User-Agent", userAgent)
	req.ContentLength = int64(len(payload))
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		r.Evidence.Notes = append(r.Evidence.Notes, "上传测速失败："+shortErr(err))
		return
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	elapsed := time.Since(start).Seconds()
	if elapsed > 0 {
		v := round2(float64(len(payload)) / elapsed / 1e6)
		r.UploadMBps = &v
		r.Evidence.Method = append(r.Evidence.Method, fmt.Sprintf(
			"上传测速：POST /__up %d 字节 / %.2fs = %.2f MB/s（HTTP %d）",
			len(payload), elapsed, v, resp.StatusCode))
	}
}
