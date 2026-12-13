package server

import (
	"context"
	"encoding/json"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/luizrabelo/norma/tool"
)

// scopedTrafficTool confines one traffic tool to the session task's
// authorized scope (db.HostInTaskScope over the task's TaskScope rows,
// snapshotted when the session's tools are assembled). The traffic store is
// global — one MITM and one SQLite index for every task — so without this
// wrapper any bound agent could list and read plaintext request/response
// bodies captured during other investigations and ship them to its LLM
// provider (audit finding
// h-trev-traffic-tools-global-plaintext-cross-task-model-disclosure).
// Refusals are indistinguishable from non-existence: an out-of-scope ID,
// host, or blob answers exactly like a missing one, so the wrapper never
// confirms that a record exists outside the task's boundary.
type scopedTrafficTool struct {
	actool.CoreTool
	tr     *traffic.Traffic
	scopes []db.TaskScope
}

func (t *scopedTrafficTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	switch t.Name() {
	case "traffic_search":
		var a struct{ Host string }
		_ = json.Unmarshal(in, &a)
		host, _, err := traffic.NormalizeSearchHost(a.Host)
		if err != nil || !db.HostInTaskScope(host, t.scopes) {
			return actool.Text("No matching traffic."), nil
		}
	case "traffic_get":
		var a struct{ ID string }
		_ = json.Unmarshal(in, &a)
		host, found, err := t.tr.HostOf(a.ID)
		if err != nil || !found || !db.HostInTaskScope(host, t.scopes) {
			return actool.Errorf("traffic record not found"), nil
		}
	case "traffic_blob":
		var a struct{ Hash string }
		_ = json.Unmarshal(in, &a)
		hosts, err := t.tr.BlobHosts(a.Hash)
		if err != nil {
			return actool.Errorf("blob not found"), nil
		}
		inScope := false
		for _, h := range hosts {
			if db.HostInTaskScope(h, t.scopes) {
				inScope = true
				break
			}
		}
		if !inScope {
			return actool.Errorf("blob not found"), nil
		}
	}
	return t.CoreTool.Call(ctx, in, tc)
}

// scopeTrafficTools wraps the traffic tools in tools with the task-scope
// predicate, preserving names/schemas so binding and deferred wiring are
// unaffected. A nil store leaves the list untouched (the traffic tools only
// exist when a store does).
func scopeTrafficTools(tools []actool.CoreTool, tr *traffic.Traffic, scopes []db.TaskScope) []actool.CoreTool {
	if tr == nil {
		return tools
	}
	out := make([]actool.CoreTool, len(tools))
	for i, tool := range tools {
		switch tool.Name() {
		case "traffic_search", "traffic_get", "traffic_blob":
			out[i] = &scopedTrafficTool{CoreTool: tool, tr: tr, scopes: scopes}
		default:
			out[i] = tool
		}
	}
	return out
}
