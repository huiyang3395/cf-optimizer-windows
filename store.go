package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Data lives next to the EXE when writable (portable, double-click and go),
// otherwise under %AppData%\CFOptimizer. History is local only.
var (
	dataDirOnce sync.Once
	dataDirPath string
)

func dataDir() string {
	dataDirOnce.Do(func() {
		exe, err := os.Executable()
		if err == nil {
			dir := filepath.Join(filepath.Dir(exe), "CFOptimizer-data")
			if os.MkdirAll(dir, 0o755) == nil {
				probe := filepath.Join(dir, ".write-probe")
				if os.WriteFile(probe, []byte("ok"), 0o644) == nil {
					os.Remove(probe)
					dataDirPath = dir
					return
				}
			}
		}
		if appData, err := os.UserConfigDir(); err == nil {
			dir := filepath.Join(appData, "CFOptimizer")
			os.MkdirAll(dir, 0o755)
			dataDirPath = dir
			return
		}
		dataDirPath = "."
	})
	return dataDirPath
}

type HistoryRun struct {
	ID         string      `json:"id"`
	StartedAt  time.Time   `json:"startedAt"`
	FinishedAt time.Time   `json:"finishedAt"`
	Options    ScanOptions `json:"options"`
	Total      int         `json:"total"`
	Usable     int         `json:"usable"`
	Best       string      `json:"best,omitempty"`
	Results    []*Result   `json:"results"`
}

var historyMu sync.Mutex

func historyPath() string { return filepath.Join(dataDir(), "history.json") }

func loadHistory() []HistoryRun {
	historyMu.Lock()
	defer historyMu.Unlock()
	return loadHistoryLocked()
}

func loadHistoryLocked() []HistoryRun {
	b, err := os.ReadFile(historyPath())
	if err != nil {
		return nil
	}
	var runs []HistoryRun
	json.Unmarshal(b, &runs)
	return runs
}

func saveHistory(opts ScanOptions, results []*Result) {
	if len(results) == 0 {
		return
	}
	usable := filterResults(results, func(r *Result) bool { return r.Connectable && r.Colo != "" })
	sorted := append([]*Result(nil), usable...)
	sortResults(sorted)
	best := ""
	if len(sorted) > 0 {
		best = sorted[0].Address() + " " + sorted[0].Colo + " " + speedText(sorted[0])
	}
	// Keep connectable results in full; cap stored rows so history stays light.
	stored := sorted
	if len(stored) > 2000 {
		stored = stored[:2000]
	}
	run := HistoryRun{
		ID:         time.Now().Format("20060102-150405"),
		StartedAt:  state.StartedAt,
		FinishedAt: time.Now(),
		Options:    opts,
		Total:      len(results),
		Usable:     len(usable),
		Best:       best,
		Results:    stored,
	}
	historyMu.Lock()
	defer historyMu.Unlock()
	runs := append([]HistoryRun{run}, loadHistoryLocked()...)
	if len(runs) > 50 {
		runs = runs[:50]
	}
	b, _ := json.Marshal(runs)
	os.WriteFile(historyPath(), b, 0o644)
}

func deleteHistory(id string) {
	historyMu.Lock()
	defer historyMu.Unlock()
	runs := loadHistoryLocked()
	out := runs[:0]
	for _, r := range runs {
		if r.ID != id {
			out = append(out, r)
		}
	}
	b, _ := json.Marshal(out)
	os.WriteFile(historyPath(), b, 0o644)
}

// Checkpoint: partial results survive a crash or accidental close, and the
// UI offers them on next start. Written atomically via rename.
func saveCheckpoint() {
	state.mu.Lock()
	snap := map[string]any{
		"savedAt": time.Now(), "phase": state.Phase,
		"options": state.Options, "results": state.Results,
	}
	state.mu.Unlock()
	b, err := json.Marshal(snap)
	if err != nil {
		return
	}
	tmp := filepath.Join(dataDir(), "checkpoint.json.tmp")
	if os.WriteFile(tmp, b, 0o644) == nil {
		os.Rename(tmp, filepath.Join(dataDir(), "checkpoint.json"))
	}
}

func loadCheckpoint() map[string]any {
	b, err := os.ReadFile(filepath.Join(dataDir(), "checkpoint.json"))
	if err != nil {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return nil
	}
	return m
}

var _ = sort.Strings
