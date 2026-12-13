package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luizrabelo/norma/llm"
)

func TestNormalizeGeminiBaseURL(t *testing.T) {
	cases := map[string]string{
		"":         "",
		"https://generativelanguage.googleapis.com/v1beta": "https://generativelanguage.googleapis.com/v1beta",
		"https://generativelanguage.googleapis.com/v1beta/": "https://generativelanguage.googleapis.com/v1beta",
		"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:generateContent": "https://generativelanguage.googleapis.com/v1beta",
		"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse": "https://generativelanguage.googleapis.com/v1beta",
		"https://generativelanguage.googleapis.com/v1beta/models":                                 "https://generativelanguage.googleapis.com/v1beta",
		"https://generativelanguage.googleapis.com/v1beta/models?pageSize=10":                      "https://generativelanguage.googleapis.com/v1beta",
		"https://proxy.example.com/gemini":                                                        "https://proxy.example.com/gemini",
	}
	for in, want := range cases {
		if got := NormalizeGeminiBaseURL(in); got != want {
			t.Errorf("NormalizeGeminiBaseURL(%q) = %q want %q", in, got, want)
		}
	}
}

func TestGeminiBaseWithVersion(t *testing.T) {
	cases := map[string]string{
		"":                                                  defaultGeminiBaseURL,
		"https://generativelanguage.googleapis.com":       "https://generativelanguage.googleapis.com/v1beta",
		"https://generativelanguage.googleapis.com/v1beta": "https://generativelanguage.googleapis.com/v1beta",
		"https://generativelanguage.googleapis.com/v1":     "https://generativelanguage.googleapis.com/v1",
		"https://proxy.example.com/gemini/v1alpha":         "https://proxy.example.com/gemini/v1alpha",
	}
	for in, want := range cases {
		if got := GeminiBaseWithVersion(in); got != want {
			t.Errorf("GeminiBaseWithVersion(%q) = %q want %q", in, got, want)
		}
	}
}

func testGeminiProvider(t *testing.T, cfg Config) *geminiProvider {
	t.Helper()
	if cfg.APIKey == "" {
		cfg.APIKey = "test-key"
	}
	p, err := newGeminiProvider(cfg, http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestGeminiBuildBodyConvertsHistory(t *testing.T) {
	p := testGeminiProvider(t, Config{BaseURL: "https://generativelanguage.googleapis.com/v1beta", Model: "gemini-2.5-pro"})
	req := llm.CompletionRequest{
		System: []string{"You are ARTEX."},
		Tools: []llm.ToolSchema{{
			Name:        "Bash",
			Description: "run shell",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"command": map[string]any{"type": "string", "description": "cmd"},
					"note": map[string]any{
						"anyOf": []any{
							map[string]any{"type": "string"},
							map[string]any{"type": "null"},
						},
					},
				},
				"required": []any{"command", "ghost"},
			},
		}},
		Messages: []llm.Message{
			llm.UserText("run ls"),
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
				{Type: llm.BlockThinking, Thinking: "thinking...", Signature: "sig-turn-1"},
				{Type: llm.BlockToolUse, ID: "call_1", Name: "Bash", Input: json.RawMessage(`{"command":"ls"}`)},
			}},
			{Role: llm.RoleUser, Content: []llm.ContentBlock{
				llm.ToolResultText("call_1", "file.txt", false),
			}},
		},
	}
	body, err := p.buildBody(req)
	if err != nil {
		t.Fatal(err)
	}
	var decoded geminiReq
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.SystemInstruction == nil || len(decoded.SystemInstruction.Parts) != 1 ||
		decoded.SystemInstruction.Parts[0].Text != "You are ARTEX." {
		t.Fatalf("systemInstruction wrong: %+v", decoded.SystemInstruction)
	}
	if len(decoded.Contents) != 3 {
		t.Fatalf("contents=%d want 3: %s", len(decoded.Contents), body)
	}
	if decoded.Contents[1].Role != "model" {
		t.Fatalf("assistant role=%q want model", decoded.Contents[1].Role)
	}
	var fc *geminiFunctionCall
	for _, part := range decoded.Contents[1].Parts {
		if part.FunctionCall != nil {
			fc = part.FunctionCall
			if part.ThoughtSignature != "sig-turn-1" {
				t.Fatalf("functionCall part thoughtSignature=%q want sig-turn-1", part.ThoughtSignature)
			}
		}
	}
	if fc == nil || fc.Name != "Bash" || fc.ID != "call_1" || fc.Args["command"] != "ls" {
		t.Fatalf("functionCall wrong: %+v", fc)
	}
	fr := decoded.Contents[2].Parts[0].FunctionResponse
	if fr == nil || fr.Name != "Bash" || fr.Response["output"] != "file.txt" {
		t.Fatalf("functionResponse wrong: %+v", fr)
	}
	// Schema sanitization: nullable anyOf collapsed, ghost required dropped.
	decl := decoded.Tools[0].FunctionDeclarations[0]
	props, _ := decl.Parameters["properties"].(map[string]any)
	note, _ := props["note"].(map[string]any)
	if note["type"] != "string" || note["nullable"] != true {
		t.Fatalf("nullable collapse wrong: %v", note)
	}
	reqList, _ := decl.Parameters["required"].([]any)
	if len(reqList) != 1 || reqList[0] != "command" {
		t.Fatalf("required filtering wrong: %v", decl.Parameters["required"])
	}
}

func TestSanitizeGeminiTopSchemaEmptyObject(t *testing.T) {
	if got := sanitizeGeminiTopSchema(map[string]any{"type": "object", "properties": map[string]any{}}); got != nil {
		t.Fatalf("empty object schema must sanitize to nil, got %v", got)
	}
	if got := sanitizeGeminiTopSchema(nil); got != nil {
		t.Fatalf("nil schema must stay nil, got %v", got)
	}
}

func TestGeminiParseResponse(t *testing.T) {
	p := testGeminiProvider(t, Config{Model: "gemini-2.5-pro"})
	raw := []byte(`{
	  "candidates": [{"content": {"role": "model", "parts": [
	    {"thought": true, "text": "Let me think", "thoughtSignature": "sigA"},
	    {"functionCall": {"name": "Bash", "args": {"command": "id"}}, "thoughtSignature": "sigB"}
	  ]}, "finishReason": "STOP"}],
	  "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5, "thoughtsTokenCount": 3, "cachedContentTokenCount": 2}
	}`)
	msg, stop, usage, err := p.parseResponse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if stop != "tool_use" {
		t.Fatalf("stop=%q want tool_use", stop)
	}
	if usage.InputTokens != 10 || usage.OutputTokens != 8 || usage.CacheReadTokens != 2 {
		t.Fatalf("usage wrong: %+v", usage)
	}
	if len(msg.Content) != 2 {
		t.Fatalf("blocks=%d want 2: %+v", len(msg.Content), msg.Content)
	}
	th := msg.Content[0]
	if th.Type != llm.BlockThinking || th.Signature != "sigA" {
		t.Fatalf("thinking block wrong: %+v", th)
	}
	tu := msg.Content[1]
	if tu.Type != llm.BlockToolUse || !strings.HasPrefix(tu.ID, syntheticGeminiCallPrefix) || tu.Name != "Bash" {
		t.Fatalf("tool_use block wrong: %+v", tu)
	}
	if got := p.lookupSignature(tu.ID); got != "sigB" {
		t.Fatalf("cached signature=%q want sigB", got)
	}

	// Blocked prompt and malformed function call are hard errors.
	if _, _, _, err := p.parseResponse([]byte(`{"promptFeedback": {"blockReason": "SAFETY"}}`)); err == nil ||
		!strings.Contains(err.Error(), "blocked") {
		t.Fatalf("blocked prompt err=%v", err)
	}
	if _, _, _, err := p.parseResponse([]byte(`{"candidates": [{"content": {"parts": []}, "finishReason": "MALFORMED_FUNCTION_CALL"}]}`)); err == nil ||
		!strings.Contains(err.Error(), "malformed") {
		t.Fatalf("malformed err=%v", err)
	}
}

func TestGeminiCompleteHTTP(t *testing.T) {
	var gotPath, gotKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotKey = r.Header.Get("x-goog-api-key")
		w.Header().Set("content-type", "application/json")
		w.Write([]byte(`{"candidates": [{"content": {"role": "model", "parts": [{"text": "hello from gemini"}]}, "finishReason": "STOP"}], "usageMetadata": {"promptTokenCount": 4, "candidatesTokenCount": 3}}`))
	}))
	defer srv.Close()

	p := testGeminiProvider(t, Config{BaseURL: srv.URL + "/v1beta", Model: "gemini-2.5-flash", APIKey: "sekret"})
	msg, stop, usage, err := p.Complete(context.Background(), llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("hi")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1beta/models/gemini-2.5-flash:generateContent" {
		t.Fatalf("path=%q", gotPath)
	}
	if gotKey != "sekret" {
		t.Fatalf("api key header=%q", gotKey)
	}
	if stop != "end_turn" || msg.Text() != "hello from gemini" || usage.InputTokens != 4 || usage.OutputTokens != 3 {
		t.Fatalf("complete result wrong: stop=%q text=%q usage=%+v", stop, msg.Text(), usage)
	}
}

func TestGeminiStreamHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, ":streamGenerateContent") {
			t.Errorf("stream path=%q", r.URL.Path)
		}
		w.Header().Set("content-type", "text/event-stream")
		w.Write([]byte("data: {\"candidates\": [{\"content\": {\"parts\": [{\"text\": \"Hel\"}]}, \"finishReason\": \"\"}]}\n\n"))
		w.Write([]byte("data: {\"candidates\": [{\"content\": {\"parts\": [{\"text\": \"lo\"}, {\"functionCall\": {\"name\": \"Bash\", \"args\": {\"command\": \"id\"}}, \"thoughtSignature\": \"sigX\"}]}, \"finishReason\": \"STOP\"}], \"usageMetadata\": {\"promptTokenCount\": 7, \"candidatesTokenCount\": 9}}\n\n"))
	}))
	defer srv.Close()

	p := testGeminiProvider(t, Config{BaseURL: srv.URL + "/v1beta", Model: "gemini-2.5-pro"})
	var events []llm.StreamEvent
	for ev, err := range p.Stream(context.Background(), llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("hi")},
	}) {
		if err != nil {
			t.Fatalf("stream err: %v", err)
		}
		events = append(events, ev)
	}
	var types []llm.StreamEventType
	for _, ev := range events {
		types = append(types, ev.Type)
	}
	joined := ""
	for _, ev := range events {
		if ev.Type == llm.SETextDelta {
			joined += ev.Text
		}
	}
	if joined != "Hello" {
		t.Fatalf("text deltas joined=%q events=%v", joined, types)
	}
	hasToolStart, hasInput, hasDelta, hasStop := false, false, false, false
	for _, ev := range events {
		switch ev.Type {
		case llm.SEToolUseStart:
			hasToolStart = true
			if ev.ToolName != "Bash" || !strings.HasPrefix(ev.ToolID, syntheticGeminiCallPrefix) {
				t.Fatalf("tool start wrong: %+v", ev)
			}
		case llm.SEToolInputJSON:
			hasInput = true
			if !strings.Contains(ev.Text, `"command"`) {
				t.Fatalf("tool input=%q", ev.Text)
			}
		case llm.SEMessageDelta:
			hasDelta = true
			if ev.StopReason != "tool_use" || ev.Usage.InputTokens != 7 || ev.Usage.OutputTokens != 9 {
				t.Fatalf("message delta wrong: %+v", ev)
			}
		case llm.SEMessageStop:
			hasStop = true
		}
	}
	if !hasToolStart || !hasInput || !hasDelta || !hasStop {
		t.Fatalf("missing events: start=%v input=%v delta=%v stop=%v (%v)", hasToolStart, hasInput, hasDelta, hasStop, types)
	}
}

func TestGeminiThinkingConfig(t *testing.T) {
	p25 := testGeminiProvider(t, Config{Model: "gemini-2.5-pro", ReasoningEffort: "high"})
	tc := p25.buildThinkingConfig("")
	if tc == nil || tc.ThinkingBudget == nil || *tc.ThinkingBudget != 16384 {
		t.Fatalf("2.5 high budget wrong: %+v", tc)
	}
	if got := p25.buildThinkingConfig("disabled"); got != nil {
		t.Fatalf("per-request disabled must omit thinkingConfig, got %+v", got)
	}
	p3 := testGeminiProvider(t, Config{Model: "gemini-3-pro-preview", ReasoningEffort: "xhigh", ThinkingType: "enabled"})
	tc3 := p3.buildThinkingConfig("")
	if tc3 == nil || tc3.ThinkingLevel != "high" || tc3.IncludeThoughts == nil || !*tc3.IncludeThoughts {
		t.Fatalf("gemini-3 thinking config wrong: %+v", tc3)
	}
}

func TestConfigFromAndEnvGemini(t *testing.T) {
	c := ConfigFrom("gemini", "", "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:generateContent?key=xyz", "k", "")
	if c.Format != FormatGemini || c.Model != defaultGeminiModel ||
		c.BaseURL != "https://generativelanguage.googleapis.com/v1beta" {
		t.Fatalf("ConfigFrom gemini wrong: %+v", c)
	}
	if c.Provider() != "gemini" {
		t.Fatalf("Provider()=%q", c.Provider())
	}
	if _, err := c.NewProvider(); err != nil {
		t.Fatalf("NewProvider gemini: %v", err)
	}

	t.Setenv("ARTEX_LLM_PROVIDER", "gemini")
	t.Setenv("GEMINI_API_KEY", "env-key")
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "")
	envCfg, ok := FromEnv()
	if !ok || envCfg.Format != FormatGemini || envCfg.APIKey != "env-key" {
		t.Fatalf("FromEnv gemini wrong: %+v ok=%v", envCfg, ok)
	}
}
