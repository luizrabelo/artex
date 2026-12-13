package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/scaningest"
	acperm "github.com/luizrabelo/norma/permission"
	actool "github.com/luizrabelo/norma/tool"
)

// ingestScanOutput is the ingest_scan_output agent tool: it parses a
// scanner output file from the task workspace (bbot JSONL, nmap -oX XML,
// httpx -jsonl, nuclei -jsonl) with scaningest and registers the typed
// assets through the same path as insert_assets — asset-gate rules,
// task-source attribution and auto-scope included. Nuclei matches are also
// recorded as findings when an exploration store is bound.
//
// Safety notes:
//   - The file path is confined to the task workspace (or the session
//     working directory when not task-bound), symlinks included, via the
//     same pathWithinRoot rule the built-in file tools use.
//   - bbot events tagged scope_distance >= 1 never become assets here;
//     they are only counted. (The operator HTTP ingest has no such filter:
//     an operator uploading a file is an explicit instruction.)
//   - Only typed, validated fields become assets (see scaningest); free
//     text in scanner files cannot inject hosts or URLs.
func (t *ToolSet) ingestScanOutput() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "ingest_scan_output",
		Description: "Ingest a scanner output file from the workspace into the asset graph. " +
			"Supported formats: bbot JSONL (output.json), nmap -oX XML, httpx -jsonl, nuclei -jsonl (format=auto detects). " +
			"Only typed, validated fields become assets; out-of-scope bbot events (scope_distance >= 1) are counted but not ingested; nuclei matches are also recorded as findings. " +
			"Returns counters plus per-item insert errors. The path must stay inside the task workspace.",
		Schema: obj(map[string]any{
			"path":   str("Path of the scanner output file, relative to the workspace or absolute inside it (required)"),
			"format": str("auto|bbot|nmap|httpx|nuclei (default auto)"),
		}, "path"),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("ingest_scan_output is unavailable: AssetStore is not initialized"), nil
			}
			var a struct {
				Path   string `json:"path"`
				Format string `json:"format"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(a.Path) == "" {
				return actool.Errorf("path is required"), nil
			}
			wd := ""
			if tc != nil {
				wd = tc.WorkingDir
			}
			// Confine the read to the task workspace when task-bound,
			// else to the session working directory.
			confineRoot := TaskRootOf(wd)
			if confineRoot == "" {
				confineRoot = wd
			}
			if confineRoot != "" && !pathWithinRoot(confineRoot, wd, a.Path) {
				return actool.Errorf(fmt.Sprintf("path %q is outside the workspace (%s); ingest_scan_output only reads files inside the task directory", a.Path, confineRoot)), nil
			}
			abs := a.Path
			if !filepath.IsAbs(abs) {
				if wd == "" {
					return actool.Errorf("relative path requires a session working directory"), nil
				}
				abs = filepath.Join(wd, abs)
			}
			f, err := os.Open(filepath.Clean(abs))
			if err != nil {
				return actool.Errorf(fmt.Sprintf("cannot open %s: %v", a.Path, err)), nil
			}
			defer f.Close() //nolint:errcheck

			format := a.Format
			res, err := scaningest.Parse(format, f, scaningest.Options{InScopeOnly: true})
			if err != nil {
				return actool.Errorf("ingest failed: " + err.Error()), nil
			}

			out := map[string]any{
				"format":             res.Format,
				"events":             res.Events,
				"skipped_lines":      res.Skipped,
				"oversized_lines":    res.Oversized,
				"out_of_scope_events": res.OutOfScope,
				"truncated":          res.Truncated,
			}

			// Assets go through insert_assets itself so gating,
			// attribution and auto-scope semantics stay identical
			// to hand-inserted assets.
			inserted, assetErrs := 0, 0
			if len(res.Assets) > 0 {
				payload, merr := json.Marshal(map[string]any{"assets": res.Assets})
				if merr != nil {
					return actool.Errorf("internal: marshal assets: " + merr.Error()), nil
				}
				rres, cerr := t.insertAssets().Call(ctx, payload, tc)
				if cerr != nil {
					return actool.Errorf("insert_assets failed: " + cerr.Error()), nil
				}
				var rep struct {
					Results []json.RawMessage `json:"results"`
					Errors  []json.RawMessage `json:"errors"`
				}
				_ = json.Unmarshal([]byte(rres.Flatten()), &rep)
				inserted = len(rep.Results)
				assetErrs = len(rep.Errors)
			}
			out["assets_inserted"] = inserted
			out["assets_failed"] = assetErrs

			// Nuclei findings become real findings when we have an
			// exploration store and a task; otherwise they are
			// counted as skipped, never silently dropped.
			recorded, skippedFindings, findingErrs := 0, 0, 0
			for _, fd := range res.Findings {
				if t.ts == nil || t.taskID == 0 {
					skippedFindings++
					continue
				}
				_, ferr := t.ts.RecordFinding(ctx, db.RecordFindingInput{
					TaskID:    t.taskID,
					IntentID:  t.ownerNode,
					VulnClass: fd.VulnClass,
					Name:      fd.Name,
					Severity:  fd.Severity,
					Summary:   fd.Summary,
					Evidence:  fd.Evidence,
					Worker:    t.worker,
				})
				if ferr != nil {
					findingErrs++
					continue
				}
				recorded++
			}
			out["findings_recorded"] = recorded
			out["findings_skipped"] = skippedFindings
			out["findings_failed"] = findingErrs
			if t.notifyFinding != nil && recorded > 0 {
				t.notifyFinding(t.ownerNode, fmt.Sprintf("ingested scanner output %s: %d finding(s) recorded", res.Format, recorded))
			}
			return jsonResult(out)
		},
	})
}
