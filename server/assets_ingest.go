package server

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/scaningest"
)

// ingestAssets handles POST /api/assets/ingest?format=bbot|nmap|httpx|nuclei|auto&task_id=N
// with the raw scanner output as the request body (capped at
// scaningest.MaxInputBytes). Parsed assets are upserted through the same
// store methods as POST /api/assets; nuclei findings are recorded as
// findings when task_id is present. Unlike the agent tool, bbot events are
// ingested regardless of scope_distance: an operator uploading a file is
// making an explicit decision, and the response reports how many events
// were tagged out of scope.
func (s *Server) ingestAssets(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil || s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	q := r.URL.Query()
	var taskID int64
	if v := strings.TrimSpace(q.Get("task_id")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			writeErr(w, 400, "task_id must be a non-negative integer")
			return
		}
		taskID = n
	}

	res, err := scaningest.Parse(q.Get("format"), http.MaxBytesReader(w, r.Body, scaningest.MaxInputBytes+1), scaningest.Options{})
	if err != nil {
		msg := err.Error()
		if strings.Contains(msg, "too large") || strings.Contains(msg, "exceeds") {
			writeErr(w, http.StatusRequestEntityTooLarge, msg)
			return
		}
		writeErr(w, 400, msg)
		return
	}

	inserted, failed := 0, 0
	var errSample []string
	for _, it := range res.Assets {
		if _, err := as.ApplyAssetItem(it, taskID); err != nil {
			failed++
			if len(errSample) < 50 {
				errSample = append(errSample, it.Type+": "+err.Error())
			}
			continue
		}
		inserted++
	}

	recorded, findingsSkipped, findingsFailed := 0, 0, 0
	for _, fd := range res.Findings {
		if taskID == 0 {
			findingsSkipped++
			continue
		}
		if _, err := s.m.pg.AddFinding(taskID, 0, fd.VulnClass, fd.Name, fd.Severity, fd.Summary, fd.Evidence, "scan-ingest", nil); err != nil {
			findingsFailed++
			continue
		}
		recorded++
	}

	writeJSON(w, 200, map[string]any{
		"format":              res.Format,
		"events":              res.Events,
		"assets_inserted":     inserted,
		"assets_failed":       failed,
		"errors":              errSample,
		"findings_recorded":   recorded,
		"findings_skipped":    findingsSkipped,
		"findings_failed":     findingsFailed,
		"skipped_lines":       res.Skipped,
		"oversized_lines":     res.Oversized,
		"out_of_scope_events": res.OutOfScope,
		"truncated":           res.Truncated,
	})
}
