package main

import (
	"context"
	"fmt"
	"html"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Telegram channel source: the public web preview t.me/s/<channel> needs
// no login. Default channel is C_CFly, same as the original app; the
// channel name is user-editable. Entries keep their post time so stale
// IPs are visible as stale.
type TelegramEntry struct {
	IP       string `json:"ip"`
	Port     int    `json:"port"`
	Label    string `json:"label,omitempty"`
	PostedAt string `json:"postedAt,omitempty"`
	Context  string `json:"context,omitempty"`
}

var (
	tgPostRe = regexp.MustCompile(`data-post="[^/"]+/(\d+)"`)
	tgTimeRe = regexp.MustCompile(`<time[^>]+datetime="([^"]+)"`)
	tagRe    = regexp.MustCompile(`<[^>]+>`)
)

func fetchTelegram(ctx context.Context, channel string, pages int) ([]TelegramEntry, string, error) {
	if channel == "" {
		channel = "C_CFly"
	}
	if pages <= 0 {
		pages = 3
	}
	if pages > 50 {
		pages = 50
	}
	seen := map[string]bool{}
	var out []TelegramEntry
	before := ""
	for p := 0; p < pages; p++ {
		url := "https://t.me/s/" + channel
		if before != "" {
			url += "?before=" + before
		}
		req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "+userAgent)
		client := &http.Client{Timeout: 20 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			if p == 0 {
				return nil, "", fmt.Errorf("拉取频道失败：%s", shortErr(err))
			}
			break
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if resp.StatusCode != 200 {
			if p == 0 {
				return nil, "", fmt.Errorf("频道返回 HTTP %d（频道名对吗？）", resp.StatusCode)
			}
			break
		}
		entries, smallest := parseTelegramPage(string(body))
		for _, e := range entries {
			key := e.IP + ":" + strconv.Itoa(e.Port)
			if !seen[key] {
				seen[key] = true
				out = append(out, e)
			}
		}
		if smallest == "" || smallest == before {
			break
		}
		before = smallest
	}
	note := fmt.Sprintf("频道 %s：抓取 %d 页，去重后 %d 个 IP:端口。频道 IP 是别人测的，送去扫描后以本机实测为准。",
		channel, pages, len(out))
	return out, note, nil
}

func parseTelegramPage(page string) ([]TelegramEntry, string) {
	locs := tgPostRe.FindAllStringSubmatchIndex(page, -1)
	if len(locs) == 0 {
		return parseTelegramText(htmlToText(page), ""), ""
	}
	smallest := ""
	var out []TelegramEntry
	for i, loc := range locs {
		id := page[loc[2]:loc[3]]
		if smallest == "" || len(id) < len(smallest) || (len(id) == len(smallest) && id < smallest) {
			smallest = id
		}
		end := len(page)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		block := page[loc[0]:end]
		posted := ""
		if m := tgTimeRe.FindStringSubmatch(block); m != nil {
			posted = m[1]
		}
		out = append(out, parseTelegramText(htmlToText(block), posted)...)
	}
	return out, smallest
}

func htmlToText(s string) string {
	s = strings.ReplaceAll(s, "<br>", "\n")
	s = strings.ReplaceAll(s, "<br/>", "\n")
	s = tagRe.ReplaceAllString(s, "\n")
	s = html.UnescapeString(s)
	var lines []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}

func parseTelegramText(text, postedAt string) []TelegramEntry {
	var out []TelegramEntry
	for _, line := range strings.Split(text, "\n") {
		for _, m := range ipPortRe.FindAllStringSubmatch(line, -1) {
			port := 443
			if m[2] != "" {
				port, _ = strconv.Atoi(m[2])
			}
			label := ""
			if i := strings.Index(line, "#"); i >= 0 {
				label = strings.TrimSpace(line[i+1:])
				if j := strings.IndexAny(label, " \t"); j >= 0 {
					label = label[:j]
				}
			}
			ctx := line
			if len(ctx) > 120 {
				ctx = ctx[:120]
			}
			out = append(out, TelegramEntry{
				IP: m[1], Port: port, Label: label, PostedAt: postedAt, Context: ctx,
			})
		}
	}
	return out
}
