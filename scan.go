package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type candidate struct {
	IP     string `json:"ip"`
	Port   int    `json:"port"`
	Source string `json:"source"`
}

// --- candidate generation -------------------------------------------------

func fetchOfficialRanges(ctx context.Context) ([]string, string) {
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://www.cloudflare.com/ips-v4", nil)
	req.Header.Set("User-Agent", userAgent)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return builtinCFRanges, "内置官方段（刷新失败：" + err.Error() + "）"
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var ranges []string
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if _, _, err := net.ParseCIDR(line); err == nil {
			ranges = append(ranges, line)
		}
	}
	if len(ranges) == 0 {
		return builtinCFRanges, "内置官方段（官网返回为空）"
	}
	return ranges, "Cloudflare 官网 ips-v4（本次扫描时刷新）"
}

// sampleOfficial draws count IPs spread across /24 units of the ranges,
// one random host per unit first, then more rounds — same anti-clustering
// idea as the original samplePer24.
func sampleOfficial(ranges []string, count int, rnd *rand.Rand) []string {
	type unit struct{ base uint32 }
	var units []unit
	for _, cidr := range ranges {
		_, ipnet, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		ip4 := ipnet.IP.To4()
		if ip4 == nil {
			continue
		}
		ones, _ := ipnet.Mask.Size()
		base := ipToU32(ip4)
		if ones >= 24 {
			units = append(units, unit{base})
			continue
		}
		n := 1 << (24 - ones)
		for i := 0; i < n; i++ {
			units = append(units, unit{base + uint32(i)*256})
		}
	}
	if len(units) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for len(out) < count {
		rnd.Shuffle(len(units), func(i, j int) { units[i], units[j] = units[j], units[i] })
		progress := false
		for _, u := range units {
			if len(out) >= count {
				break
			}
			host := uint32(rnd.Intn(254) + 1)
			ip := u32ToIP(u.base + host)
			if !seen[ip] {
				seen[ip] = true
				out = append(out, ip)
				progress = true
			}
		}
		if !progress {
			break
		}
	}
	return out
}

func ipToU32(ip net.IP) uint32 {
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}
func u32ToIP(v uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", v>>24, (v>>16)&255, (v>>8)&255, v&255)
}

var ipPortRe = regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?`)

// parseCustomCandidates accepts arbitrary pasted text: IPs, IP:port, CIDR,
// CSV lines, "IP:port#备注 速度" export lines from the original app.
func parseCustomCandidates(text string, defaultPorts []int, limit int) []candidate {
	seen := map[string]bool{}
	var out []candidate
	add := func(ip string, port int) {
		if net.ParseIP(ip) == nil || port < 1 || port > 65535 {
			return
		}
		key := ip + ":" + strconv.Itoa(port)
		if seen[key] || len(out) >= limit {
			return
		}
		seen[key] = true
		out = append(out, candidate{IP: ip, Port: port, Source: "自定义"})
	}
	for _, line := range strings.FieldsFunc(text, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';' || r == '\t'
	}) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if i := strings.Index(line, "#"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if _, ipnet, err := net.ParseCIDR(line); err == nil {
			ones, bits := ipnet.Mask.Size()
			if bits == 32 && ones >= 16 {
				base := ipToU32(ipnet.IP.To4())
				total := 1 << (32 - ones)
				step := 1
				if total > 4096 {
					step = total / 4096
				}
				for i := 0; i < total && len(out) < limit; i += step {
					for _, p := range defaultPorts {
						add(u32ToIP(base+uint32(i)), p)
					}
				}
				continue
			}
		}
		for _, m := range ipPortRe.FindAllStringSubmatch(line, -1) {
			if m[2] != "" {
				p, _ := strconv.Atoi(m[2])
				add(m[1], p)
			} else {
				for _, p := range defaultPorts {
					add(m[1], p)
				}
			}
		}
	}
	return out
}

// --- probing ---------------------------------------------------------------

const userAgent = "CFOptimizer-Windows/1.0 (+https://github.com/huiyang3395/cf-optimizer-windows)"

// dialIPClient returns an HTTP client whose connections always go to the
// candidate IP, while TLS SNI and Host use the given hostname. This is the
// core trick of every CF optimizer, made explicit here.
func dialIPClient(ip string, port int, host string, useTLS bool, timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: timeout}
	tr := &http.Transport{
		DisableKeepAlives:  true,
		DisableCompression: true,
		TLSClientConfig:    &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
		},
	}
	if useTLS {
		tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &tls.Dialer{NetDialer: dialer, Config: tr.TLSClientConfig}
			return d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
		}
	}
	return &http.Client{Transport: tr}
}

func probeOne(ctx context.Context, c candidate, opts ScanOptions) *Result {
	r := &Result{
		ID:       c.IP + ":" + strconv.Itoa(c.Port),
		IP:       c.IP,
		Port:     c.Port,
		TLS:      isTLSPort(c.Port),
		Source:   c.Source,
		Stage:    "tcp",
		TestedAt: time.Now(),
	}
	r.Evidence.Method = append(r.Evidence.Method,
		fmt.Sprintf("TCP 连接 %s ×%d（超时 %dms），取中位数", r.Address(), opts.Probes, opts.TimeoutMs))
	timeout := time.Duration(opts.TimeoutMs) * time.Millisecond
	failures := 0
	for i := 0; i < opts.Probes; i++ {
		start := time.Now()
		d := net.Dialer{Timeout: timeout}
		conn, err := d.DialContext(ctx, "tcp", r.Address())
		if err != nil {
			failures++
			r.Evidence.ProbeErrors = append(r.Evidence.ProbeErrors, shortErr(err))
			continue
		}
		ms := float64(time.Since(start).Microseconds()) / 1000
		r.SamplesMs = append(r.SamplesMs, round2(ms))
		conn.Close()
	}
	r.LossPercent = round2(float64(failures) / float64(opts.Probes) * 100)
	if len(r.SamplesMs) == 0 {
		r.Error = "TCP 全部超时/拒绝"
		r.computeScore()
		return r
	}
	r.Connectable = true
	lat := round2(median(r.SamplesMs))
	r.LatencyMs = &lat
	jit := round2(stddev(r.SamplesMs))
	r.JitterMs = &jit

	// TLS + /cdn-cgi/trace on the same IP: proves it really lands on
	// Cloudflare and tells us which colo answered.
	r.Stage = "trace"
	host := "speed.cloudflare.com"
	scheme := "https"
	if !r.TLS {
		scheme = "http"
	}
	r.Evidence.Method = append(r.Evidence.Method,
		fmt.Sprintf("%s GET %s://%s/cdn-cgi/trace（直连该 IP，SNI/Host=%s）",
			strings.ToUpper(scheme), scheme, r.Address(), host))
	client := dialIPClient(c.IP, c.Port, host, r.TLS, timeout+2*time.Second)
	reqCtx, cancel := context.WithTimeout(ctx, timeout+3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(reqCtx, "GET", scheme+"://"+host+"/cdn-cgi/trace", nil)
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		r.Error = "trace 失败：" + shortErr(err)
		r.Evidence.Notes = append(r.Evidence.Notes, "TCP 通但 trace 不通：可能不是 CF 边缘或该端口不服务此 SNI")
		r.computeScore()
		return r
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	r.HTTPStatus = resp.StatusCode
	r.Evidence.HTTPStatus = resp.StatusCode
	r.Evidence.Headers = pickHeaders(resp.Header, "cf-ray", "server", "content-type")
	r.CFRay = resp.Header.Get("cf-ray")
	if resp.TLS != nil {
		r.TLSVersion = tlsVersionName(resp.TLS.Version)
	}
	trace := parseTrace(string(body))
	r.Evidence.Trace = trace
	r.Evidence.TraceRaw = strings.TrimSpace(string(body))
	r.Colo = trace["colo"]
	if r.Colo == "" {
		r.Colo = coloFromRay(r.CFRay)
	}
	r.Loc = trace["loc"]
	r.Stage = "done"
	r.computeScore()
	return r
}

func parseTrace(s string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		if i := strings.Index(line, "="); i > 0 {
			out[strings.TrimSpace(line[:i])] = strings.TrimSpace(line[i+1:])
		}
	}
	return out
}

func coloFromRay(ray string) string {
	if i := strings.LastIndex(ray, "-"); i >= 0 && i+1 < len(ray) {
		return ray[i+1:]
	}
	return ""
}

func pickHeaders(h http.Header, keys ...string) map[string]string {
	out := map[string]string{}
	for _, k := range keys {
		if v := h.Get(k); v != "" {
			out[k] = v
		}
	}
	return out
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func shortErr(err error) string {
	s := err.Error()
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}

// --- pipeline ---------------------------------------------------------------

type scanState struct {
	mu        sync.Mutex
	Running   bool         `json:"running"`
	Phase     string       `json:"phase"`
	Total     int          `json:"total"`
	Done      int          `json:"done"`
	StartedAt time.Time    `json:"startedAt,omitempty"`
	Options   *ScanOptions `json:"options,omitempty"`
	RangeNote string       `json:"rangeNote,omitempty"`
	Results   []*Result    `json:"results"`
	Log       []string     `json:"log"`
	cancel    context.CancelFunc
}

var state = &scanState{Phase: "idle"}

func (s *scanState) logf(format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	line := time.Now().Format("15:04:05") + " " + fmt.Sprintf(format, args...)
	s.Log = append(s.Log, line)
	if len(s.Log) > 300 {
		s.Log = s.Log[len(s.Log)-300:]
	}
}

func (s *scanState) snapshot() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	results := make([]*Result, len(s.Results))
	copy(results, s.Results)
	sortResults(results)
	return map[string]any{
		"running": s.Running, "phase": s.Phase, "total": s.Total, "done": s.Done,
		"startedAt": s.StartedAt, "options": s.Options, "rangeNote": s.RangeNote,
		"results": results, "log": append([]string(nil), s.Log...),
	}
}

func sortResults(rs []*Result) {
	sort.SliceStable(rs, func(i, j int) bool {
		a, b := rs[i], rs[j]
		if a.Connectable != b.Connectable {
			return a.Connectable
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		av, bv := 1e9, 1e9
		if a.LatencyMs != nil {
			av = *a.LatencyMs
		}
		if b.LatencyMs != nil {
			bv = *b.LatencyMs
		}
		return av < bv
	})
}

func runScan(ctx context.Context, opts ScanOptions, preset []candidate) {
	defer func() {
		state.mu.Lock()
		state.Running = false
		if state.Phase != "cancelled" {
			state.Phase = "done"
		}
		results := state.Results
		state.mu.Unlock()
		saveHistory(opts, results)
		saveCheckpoint()
	}()

	var cands []candidate
	switch {
	case preset != nil:
		cands = preset
	case opts.Source == "custom":
		cands = parseCustomCandidates(opts.CustomText, opts.Ports, opts.Count*len(opts.Ports))
	default:
		ranges := builtinCFRanges
		note := "内置官方段"
		if opts.RefreshRange {
			ranges, note = fetchOfficialRanges(ctx)
		}
		state.mu.Lock()
		state.RangeNote = note
		state.mu.Unlock()
		ips := sampleOfficial(ranges, opts.Count, rand.New(rand.NewSource(time.Now().UnixNano())))
		for _, ip := range ips {
			for _, p := range opts.Ports {
				cands = append(cands, candidate{IP: ip, Port: p, Source: "官方段"})
			}
		}
	}
	state.mu.Lock()
	state.Total = len(cands)
	state.Done = 0
	state.Results = nil
	state.Phase = "scan"
	state.mu.Unlock()
	state.logf("候选 %d 个（IP×端口），并发 %d，每 IP 探测 %d 次", len(cands), opts.Concurrency, opts.Probes)
	if len(cands) == 0 {
		state.logf("没有候选：请检查自定义输入格式")
		return
	}

	jobs := make(chan candidate)
	var wg sync.WaitGroup
	workers := opts.Concurrency
	if workers > len(cands) {
		workers = len(cands)
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range jobs {
				r := probeOne(ctx, c, opts)
				state.mu.Lock()
				state.Results = append(state.Results, r)
				state.Done++
				if state.Done%200 == 0 {
					go saveCheckpoint()
				}
				state.mu.Unlock()
			}
		}()
	}
feed:
	for _, c := range cands {
		select {
		case <-ctx.Done():
			break feed
		case jobs <- c:
		}
	}
	close(jobs)
	wg.Wait()
	if ctx.Err() != nil {
		state.mu.Lock()
		state.Phase = "cancelled"
		state.mu.Unlock()
		state.logf("已取消，保留已测结果")
		return
	}

	// Coarse speed: top by latency, limited parallelism (shared bandwidth,
	// only for ranking). Fine speed: serial, exclusive bandwidth, real number.
	connectable := filterResults(state.Results, func(r *Result) bool {
		return r.Connectable && r.Colo != "" && coloAllowed(r.Colo, opts.ColoFilter)
	})
	sort.Slice(connectable, func(i, j int) bool {
		return *connectable[i].LatencyMs < *connectable[j].LatencyMs
	})
	state.logf("可连通且确认 CF 机房 %d 个", len(connectable))

	if opts.CoarseTop > 0 && len(connectable) > 0 {
		n := min(opts.CoarseTop, len(connectable))
		state.mu.Lock()
		state.Phase = "coarse-speed"
		state.mu.Unlock()
		state.logf("粗测下载：延迟最低 %d 个，%d 路并行，每路 %.1fs（共享带宽，仅排序）", n, 8, opts.CoarseSecs)
		sem := make(chan struct{}, 8)
		var wg2 sync.WaitGroup
		for _, r := range connectable[:n] {
			wg2.Add(1)
			sem <- struct{}{}
			go func(r *Result) {
				defer wg2.Done()
				defer func() { <-sem }()
				applySpeed(ctx, r, opts, opts.CoarseSecs, "coarse")
			}(r)
		}
		wg2.Wait()
	}

	if opts.FineTop > 0 && len(connectable) > 0 {
		ranked := filterResults(connectable, func(r *Result) bool { return r.DownloadMBps != nil })
		if len(ranked) == 0 {
			ranked = connectable
		}
		sort.Slice(ranked, func(i, j int) bool {
			av, bv := 0.0, 0.0
			if ranked[i].DownloadMBps != nil {
				av = *ranked[i].DownloadMBps
			}
			if ranked[j].DownloadMBps != nil {
				bv = *ranked[j].DownloadMBps
			}
			return av > bv
		})
		n := min(opts.FineTop, len(ranked))
		state.mu.Lock()
		state.Phase = "fine-speed"
		state.mu.Unlock()
		state.logf("精测下载：最快 %d 个串行独占带宽，每路 %.1fs（这是可引用的真数）", n, opts.FineSecs)
		for i, r := range ranked[:n] {
			if ctx.Err() != nil {
				break
			}
			applySpeed(ctx, r, opts, opts.FineSecs, "fine")
			if opts.TestUpload {
				applyUpload(ctx, r, opts)
			}
			state.mu.Lock()
			state.Done = state.Total // progress bar stays full; phase text carries detail
			state.mu.Unlock()
			state.logf("精测 %d/%d %s → %s", i+1, n, r.Address(), speedText(r))
			go saveCheckpoint()
		}
	}
	state.logf("完成。结果按综合分排序，点任意一行看证据链。")
}

func coloAllowed(colo string, filter []string) bool {
	if len(filter) == 0 {
		return true
	}
	for _, f := range filter {
		if strings.EqualFold(f, colo) {
			return true
		}
	}
	return false
}

func filterResults(rs []*Result, keep func(*Result) bool) []*Result {
	var out []*Result
	for _, r := range rs {
		if keep(r) {
			out = append(out, r)
		}
	}
	return out
}

func speedText(r *Result) string {
	if r.DownloadMBps == nil {
		return "测速失败（" + r.Error + "）"
	}
	return fmt.Sprintf("%.2f MB/s（%s）", *r.DownloadMBps, r.Colo)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
