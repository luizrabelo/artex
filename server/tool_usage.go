package server

import (
	"context"
	"encoding/json"
	"log"

	actool "github.com/luizrabelo/norma/tool"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

type toolUsageRecorder interface {
	InsertToolUsage(*db.ToolUsage) error
}

// toolObservationRecorder is implemented by stores that also keep capped
// per-call input/output text for fact provenance (see db.ToolObservation).
type toolObservationRecorder interface {
	InsertToolObservation(explorationID int64, toolKey, inputText, outputText string) error
}

const (
	maxObservationInput  = 16 << 10  // 16 KiB of call input kept per observation
	maxObservationOutput = 64 << 10  // 64 KiB of tool result kept per observation
)

func capObservationText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

// meteredTool records one row immediately before a catalog tool is invoked. It
// embeds the resolved tool so schema overrides, defaults and permission behavior
// remain unchanged.
type meteredTool struct {
	actool.CoreTool
	recorder toolUsageRecorder
	toolKey  string
	agentKey string
	ri       agent.RunInfo
}

func meterTool(t actool.CoreTool, recorder toolUsageRecorder, toolKey, agentKey string, ri agent.RunInfo) actool.CoreTool {
	if recorder == nil {
		return t
	}
	return &meteredTool{CoreTool: t, recorder: recorder, toolKey: toolKey, agentKey: agentKey, ri: ri}
}

func (m *meteredTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if err := m.recorder.InsertToolUsage(&db.ToolUsage{
		ToolKey:       m.toolKey,
		AgentKey:      m.agentKey,
		TaskID:        m.ri.TaskID,
		ExplorationID: m.ri.ExplorationID,
		IntentID:      m.ri.IntentID,
		SessionID:     m.ri.SessionID,
	}); err != nil {
		log.Printf("[toolusage] insert %s: %v", m.toolKey, err)
	}
	result, err := m.CoreTool.Call(ctx, input, tc)
	// Best-effort provenance observation (task-bound calls only): capped
	// input/output text that record_fact can later tie quoted evidence
	// lines against. A failure here must never affect the tool result.
	if obs, ok := m.recorder.(toolObservationRecorder); ok && m.ri.ExplorationID > 0 {
		outText := ""
		if err == nil {
			outText = capObservationText(result.Flatten(), maxObservationOutput)
		}
		if oerr := obs.InsertToolObservation(m.ri.ExplorationID, m.toolKey,
			capObservationText(string(input), maxObservationInput), outText); oerr != nil {
			log.Printf("[toolusage] observation %s: %v", m.toolKey, oerr)
		}
	}
	return result, err
}
