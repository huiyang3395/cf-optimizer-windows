package main

import (
	"encoding/base64"
	"math/rand"
	"strings"
	"testing"
)

func testRand() *rand.Rand { return rand.New(rand.NewSource(42)) }

func TestParseCustomCandidates(t *testing.T) {
	text := "104.16.1.1\n104.17.2.2:8443#HKG 12.30MB/s\n172.64.0.0/30\nbad line\n104.16.1.1"
	cands := parseCustomCandidates(text, []int{443}, 1000)
	if len(cands) < 5 {
		t.Fatalf("expected >=5 candidates, got %d: %+v", len(cands), cands)
	}
	found := false
	for _, c := range cands {
		if c.IP == "104.17.2.2" && c.Port == 8443 {
			found = true
		}
	}
	if !found {
		t.Fatal("IP:port#label line not parsed")
	}
}

func TestSampleOfficialSpread(t *testing.T) {
	ips := sampleOfficial(builtinCFRanges, 500, testRand())
	if len(ips) != 500 {
		t.Fatalf("want 500, got %d", len(ips))
	}
	seen := map[string]bool{}
	for _, ip := range ips {
		if seen[ip] {
			t.Fatalf("duplicate %s", ip)
		}
		seen[ip] = true
	}
}

func TestParseNodeAndReplace(t *testing.T) {
	link := "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=example.com&type=ws&host=example.com&path=%2Fws#MyNode"
	n, err := parseNodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	if n.Address != "example.com" || n.Port != 443 || n.SNI != "example.com" {
		t.Fatalf("bad parse: %+v", n)
	}
	out, err := replaceNodeAddress(n, "104.16.1.1", "优选")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "104.16.1.1:443") || !strings.Contains(out, "sni=example.com") {
		t.Fatalf("replace lost fields: %s", out)
	}
}

func TestParseVMess(t *testing.T) {
	jsonStr := `{"v":"2","ps":"vm","add":"example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","net":"ws","host":"example.com","path":"/ws","tls":"tls"}`
	link := "vmess://" + base64.StdEncoding.EncodeToString([]byte(jsonStr))
	n, err := parseNodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	out, err := replaceNodeAddress(n, "104.16.9.9", "")
	if err != nil {
		t.Fatal(err)
	}
	n2, err := parseNodeLink(out)
	if err != nil || n2.Address != "104.16.9.9" {
		t.Fatalf("vmess replace failed: %v %+v", err, n2)
	}
}

func TestTelegramParse(t *testing.T) {
	page := `<div data-post="C_CFly/123"><time datetime="2026-12-20T10:00:00+00:00"></time>` +
		`<div>日本优选 IP（轮换）<br>地址：104.16.1.1:443#JP<br>104.17.2.2:8443</div></div>` +
		`<div data-post="C_CFly/122"><div>172.64.3.3:2053</div></div>`
	entries, smallest := parseTelegramPage(page)
	if smallest != "122" {
		t.Fatalf("smallest=%s", smallest)
	}
	if len(entries) != 3 {
		t.Fatalf("entries=%+v", entries)
	}
	if entries[0].PostedAt == "" {
		t.Fatal("postedAt lost")
	}
}

func TestCarrierASN(t *testing.T) {
	if carrierFromASNOrg(9808, "") != "移动" || carrierFromASNOrg(4134, "") != "电信" ||
		carrierFromASNOrg(4837, "") != "联通" || carrierFromASNOrg(13335, "Cloudflare") == "" {
		t.Fatal("ASN mapping wrong")
	}
	if parseASN("AS9808 China Mobile") != 9808 {
		t.Fatal("parseASN wrong")
	}
}

func TestScoreTransparent(t *testing.T) {
	lat, dl := 50.0, 20.0
	r := &Result{Connectable: true, LatencyMs: &lat, DownloadMBps: &dl}
	r.computeScore()
	if r.Score <= 0 || len(r.ScoreParts) != 3 {
		t.Fatalf("score=%v parts=%v", r.Score, r.ScoreParts)
	}
}

func TestExportFormats(t *testing.T) {
	lat, dl := 40.0, 15.5
	r := &Result{IP: "104.16.1.1", Port: 443, TLS: true, Connectable: true,
		Colo: "HKG", LatencyMs: &lat, DownloadMBps: &dl, Source: "官方段"}
	r.computeScore()
	txt, _, _ := exportResults("txt", []*Result{r}, "")
	if !strings.Contains(txt, "104.16.1.1:443#HKG 15.50MB/s") {
		t.Fatalf("txt export: %s", txt)
	}
	csvOut, _, _ := exportResults("csv", []*Result{r}, "")
	if !strings.Contains(csvOut, "证据方法") {
		t.Fatal("csv missing evidence column")
	}
}
