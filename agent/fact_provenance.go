package agent

import (
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// Fact provenance: a fact may prove a goal only when its evidence lines are
// verbatim lines of an actual tool output from this task, and those lines
// were not merely written by the agent itself into a tool input first (the
// classic self-echo: `echo "<claim>" > f; cat f`, then quote f's output).
// record_fact evaluates this at write time and stamps the fact payload;
// prove_goal re-checks the tie before accepting the fact as evidence.

// writeBackTools are graph write-back tools whose own inputs quote earlier
// observations (a fact's evidence, a finding's summary). Their inputs and
// outputs are excluded from both tie candidates and the self-echo scan, so
// quoting a previously recorded fact cannot manufacture provenance.
var writeBackTools = map[string]bool{
	"record_fact":   true,
	"report_finding": true,
	"prove_goal":    true,
	"goal_met":      true,
}

const maxEvidenceLines = 20

// evidenceLines splits free-form evidence into its non-blank lines.
// Lines are compared after surrounding whitespace is trimmed.
func evidenceLines(evidence string) []string {
	var out []string
	for _, line := range strings.Split(evidence, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// outputContainsLines reports whether every evidence line occurs in the
// tool output. Long lines match as substrings; short lines (under 12
// runes, e.g. "ok" or "}") must equal a whole output line, so free text
// riding on a single probative line cannot smuggle unverified claims in.
func outputContainsLines(output string, lines []string) bool {
	if len(lines) == 0 {
		return false
	}
	var outputLines map[string]bool
	for _, line := range lines {
		if utf8.RuneCountInString(line) < 12 {
			if outputLines == nil {
				outputLines = map[string]bool{}
				for _, ol := range strings.Split(output, "\n") {
					outputLines[strings.TrimSpace(ol)] = true
				}
			}
			if !outputLines[line] {
				return false
			}
			continue
		}
		if !strings.Contains(output, line) {
			return false
		}
	}
	return true
}

// inputStrings decodes a tool call's JSON input and collects every string
// value in it, so the self-echo scan compares against what the agent
// actually typed (after JSON decoding), not the escaped wire form.
func inputStrings(input string) []string {
	var v any
	if err := json.Unmarshal([]byte(input), &v); err != nil {
		return []string{input}
	}
	var out []string
	var walk func(x any)
	walk = func(x any) {
		switch t := x.(type) {
		case string:
			out = append(out, t)
		case []any:
			for _, e := range t {
				walk(e)
			}
		case map[string]any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(v)
	return out
}

// evaluateFactProvenance ties evidence lines to the newest observation
// whose output contains all of them, then runs the self-echo scan over
// every observation up to and including the tied one: if any evidence
// line already occurred in an earlier (or the tied call's own) input, the
// "observation" may be the agent quoting itself, so it does not count.
func evaluateFactProvenance(obs []db.ToolObservation, evidence string) (status string, tiedID int64, tiedTool, note string) {
	lines := evidenceLines(evidence)
	if len(lines) == 0 {
		return "unverified", 0, "", "no evidence lines quoted; only facts whose evidence quotes tool output can prove a goal"
	}
	if len(lines) > maxEvidenceLines {
		return "unverified", 0, "", "evidence quotes more than 20 lines; quote only the probative output lines (put the rest in detail)"
	}
	tied := -1
	for i := len(obs) - 1; i >= 0; i-- {
		if writeBackTools[obs[i].ToolKey] {
			continue
		}
		if outputContainsLines(obs[i].OutputText, lines) {
			tied = i
			break
		}
	}
	if tied < 0 {
		return "unverified", 0, "", "no tool output in this task contains all quoted evidence lines"
	}
	for i := 0; i <= tied; i++ {
		if writeBackTools[obs[i].ToolKey] {
			continue
		}
		for _, inStr := range inputStrings(obs[i].InputText) {
			for _, line := range lines {
				if strings.Contains(inStr, line) {
					return "unverified", 0, "", "evidence line was already present in an earlier tool input (self-authored output cannot prove a goal); quote a line the tools produced on their own"
				}
			}
		}
	}
	return "verified", obs[tied].ID, obs[tied].ToolKey, ""
}
