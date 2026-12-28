package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(v)
}

func readJSON(r *http.Request, v any) error {
	defer r.Body.Close()
	return json.NewDecoder(http.MaxBytesReader(nil, r.Body, 8<<20)).Decode(v)
}

func routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(indexHTML))
	})
	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, state.snapshot())
	})
	mux.HandleFunc("/api/scan/start", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Options    ScanOptions `json:"options"`
			Candidates []candidate `json:"candidates,omitempty"`
		}
		if err := readJSON(r, &req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		opts := req.Options
		opts.normalize()
		state.mu.Lock()
		if state.Running {
			state.mu.Unlock()
			http.Error(w, "已有扫描在运行，先停止它", 409)
			return
		}
		ctx, cancel := context.WithCancel(context.Background())
		state.Running = true
		state.Phase = "starting"
		state.StartedAt = time.Now()
		state.Options = &opts
		state.Log = nil
		state.cancel = cancel
		state.mu.Unlock()
		var preset []candidate
		if len(req.Candidates) > 0 {
			preset = req.Candidates
		}
		go runScan(ctx, opts, preset)
		writeJSON(w, map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/scan/stop", func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		if state.cancel != nil {
			state.cancel()
		}
		state.mu.Unlock()
		writeJSON(w, map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/export", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Format  string    `json:"format"`
			SNI     string    `json:"sni"`
			Results []*Result `json:"results,omitempty"`
		}
		readJSON(r, &req)
		results := req.Results
		if len(results) == 0 {
			state.mu.Lock()
			results = append([]*Result(nil), state.Results...)
			state.mu.Unlock()
		}
		content, filename, ctype := exportResults(req.Format, results, req.SNI)
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
		w.Write([]byte(content))
	})
	mux.HandleFunc("/api/node/parse", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Input string `json:"input"`
			Probe bool   `json:"probe"`
		}
		readJSON(r, &req)
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		nodes, note, err := parseNodeInput(ctx, req.Input)
		if err != nil {
			writeJSON(w, map[string]any{"error": err.Error()})
			return
		}
		if req.Probe {
			for _, n := range nodes {
				probeNode(ctx, n)
			}
		}
		writeJSON(w, map[string]any{"nodes": nodes, "note": note})
	})
	mux.HandleFunc("/api/node/replace", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Node *Node  `json:"node"`
			IP   string `json:"ip"`
			Tag  string `json:"tag"`
		}
		readJSON(r, &req)
		if req.Node == nil || req.IP == "" {
			http.Error(w, "缺 node 或 ip", 400)
			return
		}
		link, err := replaceNodeAddress(req.Node, req.IP, req.Tag)
		if err != nil {
			writeJSON(w, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, map[string]any{"link": link})
	})
	mux.HandleFunc("/api/telegram", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Channel string `json:"channel"`
			Pages   int    `json:"pages"`
		}
		readJSON(r, &req)
		ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		defer cancel()
		entries, note, err := fetchTelegram(ctx, strings.TrimSpace(req.Channel), req.Pages)
		if err != nil {
			writeJSON(w, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, map[string]any{"entries": entries, "note": note})
	})
	mux.HandleFunc("/api/carrier", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		writeJSON(w, detectCarrier(ctx))
	})
	mux.HandleFunc("/api/history", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deleteHistory(r.URL.Query().Get("id"))
			writeJSON(w, map[string]any{"ok": true})
			return
		}
		runs := loadHistory()
		// List view without full results; detail fetched by id.
		if id := r.URL.Query().Get("id"); id != "" {
			for _, run := range runs {
				if run.ID == id {
					writeJSON(w, run)
					return
				}
			}
			http.Error(w, "not found", 404)
			return
		}
		type summary struct {
			ID         string    `json:"id"`
			StartedAt  time.Time `json:"startedAt"`
			FinishedAt time.Time `json:"finishedAt"`
			Total      int       `json:"total"`
			Usable     int       `json:"usable"`
			Best       string    `json:"best"`
		}
		var out []summary
		for _, run := range runs {
			out = append(out, summary{run.ID, run.StartedAt, run.FinishedAt, run.Total, run.Usable, run.Best})
		}
		writeJSON(w, map[string]any{"runs": out, "dataDir": dataDir()})
	})
	mux.HandleFunc("/api/checkpoint", func(w http.ResponseWriter, r *http.Request) {
		cp := loadCheckpoint()
		if cp == nil {
			writeJSON(w, map[string]any{"exists": false})
			return
		}
		writeJSON(w, map[string]any{"exists": true, "checkpoint": cp})
	})
	return mux
}
