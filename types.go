package main

import (
	"math"
	"sort"
	"time"
)

// SpeedSample is one timed slice of a download test. Keeping the slices is
// what makes a speed number auditable instead of a bare claim.
type SpeedSample struct {
	AtMs  int64   `json:"atMs"`  // ms since download start
	Bytes int64   `json:"bytes"` // cumulative body bytes at that moment
	MBps  float64 `json:"mbps"`  // slice speed
}

// Evidence records exactly how a result was produced: which probes ran,
// what the server answered, and where the numbers came from.
type Evidence struct {
	Method        []string          `json:"method"`
	ProbeErrors   []string          `json:"probeErrors,omitempty"`
	TraceRaw      string            `json:"traceRaw,omitempty"`
	Trace         map[string]string `json:"trace,omitempty"`
	SpeedHost     string            `json:"speedHost,omitempty"`
	SpeedPath     string            `json:"speedPath,omitempty"`
	DownloadBytes int64             `json:"downloadBytes,omitempty"`
	DownloadSecs  float64           `json:"downloadSecs,omitempty"`
	HTTPStatus    int               `json:"httpStatus,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
	Notes         []string          `json:"notes,omitempty"`
}

// Result is one tested IP:port with all measurements and their evidence.
type Result struct {
	ID            string             `json:"id"`
	IP            string             `json:"ip"`
	Port          int                `json:"port"`
	TLS           bool               `json:"tls"`
	Source        string             `json:"source"`
	Connectable   bool               `json:"connectable"`
	LatencyMs     *float64           `json:"latencyMs,omitempty"` // median of samples
	SamplesMs     []float64          `json:"samplesMs,omitempty"`
	JitterMs      *float64           `json:"jitterMs,omitempty"` // std-dev of samples
	LossPercent   float64            `json:"lossPercent"`
	Colo          string             `json:"colo,omitempty"`
	Loc           string             `json:"loc,omitempty"`
	HTTPStatus    int                `json:"httpStatus,omitempty"`
	CFRay         string             `json:"cfRay,omitempty"`
	TLSVersion    string             `json:"tlsVersion,omitempty"`
	DownloadMBps  *float64           `json:"downloadMBps,omitempty"` // steady-state (EWMA of slices)
	DownloadAvg   *float64           `json:"downloadAvgMBps,omitempty"`
	PeakMBps      *float64           `json:"peakMBps,omitempty"`
	SpeedSamples  []SpeedSample      `json:"speedSamples,omitempty"`
	SpeedSource   string             `json:"speedSource,omitempty"`
	SpeedStage    string             `json:"speedStage,omitempty"` // coarse / fine
	UploadMBps    *float64           `json:"uploadMBps,omitempty"`
	Score         float64            `json:"score"`
	ScoreParts    map[string]float64 `json:"scoreParts,omitempty"`
	Stage         string             `json:"stage"` // tcp / tls / trace / speed / done
	Error         string             `json:"error,omitempty"`
	TestedAt      time.Time          `json:"testedAt"`
	Evidence      Evidence           `json:"evidence"`
}

func (r *Result) Address() string { return r.IP + ":" + itoa(r.Port) }

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	b := []byte{}
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}

// Score is transparent: every component is stored in ScoreParts so the UI
// can show why an IP ranked where it did.
//   speed:    0-50, log-scaled download MB/s (50 MB/s saturates)
//   latency:  0-30, 30 at 0ms decaying to 0 at 600ms
//   stability:0-20, from loss% and jitter
func (r *Result) computeScore() {
	parts := map[string]float64{}
	if r.DownloadMBps != nil && *r.DownloadMBps > 0 {
		parts["speed"] = math.Min(50, 50*math.Log1p(*r.DownloadMBps)/math.Log1p(50))
	}
	if r.LatencyMs != nil {
		parts["latency"] = math.Max(0, 30*(1-*r.LatencyMs/600))
	}
	stab := 20.0
	stab -= r.LossPercent * 0.15
	if r.JitterMs != nil {
		stab -= math.Min(8, *r.JitterMs/25)
	}
	if stab < 0 {
		stab = 0
	}
	if r.Connectable {
		parts["stability"] = stab
	}
	total := 0.0
	for _, v := range parts {
		total += v
	}
	r.ScoreParts = parts
	r.Score = math.Round(total*10) / 10
}

func median(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	cp := append([]float64(nil), xs...)
	sort.Float64s(cp)
	n := len(cp)
	if n%2 == 1 {
		return cp[n/2]
	}
	return (cp[n/2-1] + cp[n/2]) / 2
}

func stddev(xs []float64) float64 {
	if len(xs) < 2 {
		return 0
	}
	mean := 0.0
	for _, x := range xs {
		mean += x
	}
	mean /= float64(len(xs))
	v := 0.0
	for _, x := range xs {
		v += (x - mean) * (x - mean)
	}
	return math.Sqrt(v / float64(len(xs)))
}

// ScanOptions mirrors the original app's knobs, with Windows-appropriate caps.
type ScanOptions struct {
	Source       string   `json:"source"` // official / custom / telegram / history
	CustomText   string   `json:"customText,omitempty"`
	Count        int      `json:"count"`
	Ports        []int    `json:"ports"`
	Concurrency  int      `json:"concurrency"`
	Probes       int      `json:"probes"`
	TimeoutMs    int      `json:"timeoutMs"`
	Carrier      string   `json:"carrier"` // auto/cm/ct/cu
	SpeedSource  string   `json:"speedSource"`
	CustomSpeed  string   `json:"customSpeed,omitempty"`
	CoarseTop    int      `json:"coarseTop"`
	FineTop      int      `json:"fineTop"`
	CoarseSecs   float64  `json:"coarseSecs"`
	FineSecs     float64  `json:"fineSecs"`
	TestUpload   bool     `json:"testUpload"`
	ColoFilter   []string `json:"coloFilter,omitempty"`
	RefreshRange bool     `json:"refreshRange"`
}

func (o *ScanOptions) normalize() {
	if o.Count <= 0 {
		o.Count = 1000
	}
	if o.Count > 200000 {
		o.Count = 200000
	}
	if len(o.Ports) == 0 {
		o.Ports = []int{443}
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 200
	}
	if o.Concurrency > 1000 {
		o.Concurrency = 1000
	}
	if o.Probes <= 0 {
		o.Probes = 3
	}
	if o.Probes > 10 {
		o.Probes = 10
	}
	if o.TimeoutMs <= 0 {
		o.TimeoutMs = 2500
	}
	if o.CoarseTop < 0 {
		o.CoarseTop = 0
	}
	if o.FineTop < 0 {
		o.FineTop = 0
	}
	if o.CoarseSecs <= 0 {
		o.CoarseSecs = 1.5
	}
	if o.FineSecs <= 0 {
		o.FineSecs = 4
	}
	if o.Carrier == "" {
		o.Carrier = "auto"
	}
	if o.SpeedSource == "" {
		o.SpeedSource = "auto"
	}
}

// Cloudflare published IPv4 ranges (https://www.cloudflare.com/ips-v4).
// Refreshed at scan time when RefreshRange is on; this builtin copy is the
// fallback and is dated in the UI evidence.
var builtinCFRanges = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14",
	"172.64.0.0/13", "131.0.72.0/22",
}

var tlsPorts = map[int]bool{443: true, 2053: true, 2083: true, 2087: true, 2096: true, 8443: true}
var plainPorts = map[int]bool{80: true, 8080: true, 8880: true, 2052: true, 2082: true, 2086: true, 2095: true}

func isTLSPort(p int) bool {
	if plainPorts[p] {
		return false
	}
	return true // unknown ports default to TLS, same rule as the original
}
