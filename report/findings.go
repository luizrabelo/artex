package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Rendering for the Findings page's export action: converts finding rows into a summary Markdown
// report, individual Markdown files, or CSV. JSON is serialized from DTOs in the server layer.

// sortFindingsForExport sorts by severity (highest first), then by time (newest first), matching the summary report grouping.
func sortFindingsForExport(fs []*db.DBFinding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := sevRank[fs[i].Severity], sevRank[fs[j].Severity]
		if ri != rj {
			return ri < rj // Smaller sevRank means greater severity.
		}
		return fs[i].CreatedAt.After(fs[j].CreatedAt)
	})
}

// findingTitle returns a readable title: name, then category, then "Uncategorized".
func findingTitle(f *db.DBFinding) string {
	return nz(f.Name, nz(f.VulnClass, "Uncategorized"))
}

// FindingsMarkdown combines findings into one summary report (overview grouped by severity,
// with category, status, task, evidence, and detailed report for each finding).
func FindingsMarkdown(fs []*db.DBFinding, generatedAt time.Time) string {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var b strings.Builder
	b.WriteString("# Vulnerability Findings Summary\n\n")
	fmt.Fprintf(&b, "- **Generated**: %s\n", generatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **Total findings**: %d\n\n", len(items))

	// Summary: counts for each severity.
	counts := map[string]int{}
	for _, f := range items {
		counts[f.Severity]++
	}
	b.WriteString("## Summary\n\n")
	b.WriteString("| Severity | Count |\n| --- | --- |\n")
	for _, s := range []struct{ key, label string }{
		{"critical", "Critical"}, {"high", "High"}, {"medium", "Medium"}, {"low", "Low"},
	} {
		fmt.Fprintf(&b, "| %s | %d |\n", s.label, counts[s.key])
	}
	b.WriteString("\n")

	if len(items) == 0 {
		b.WriteString("_No matching findings._\n")
		return b.String()
	}

	b.WriteString("## Finding Details\n\n")
	for i, f := range items {
		fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, mdSingleLine(strings.ToUpper(nz(f.Severity, "info"))), mdSingleLine(findingTitle(f)))
		if f.VulnClass != "" {
			fmt.Fprintf(&b, "- **Category**: %s\n", mdSingleLine(f.VulnClass))
		}
		fmt.Fprintf(&b, "- **Status**: %s\n", mdSingleLine(nz(f.Status, "pending")))
		if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
			fmt.Fprintf(&b, "- **Task**: %s\n", mdSingleLine(desc))
		}
		fmt.Fprintf(&b, "- **Discovered**: %s\n\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
		if s := strings.TrimSpace(f.Summary); s != "" {
			fmt.Fprintf(&b, "%s\n\n", mdSafeParagraph(s))
		}
		if e := strings.TrimSpace(f.Evidence); e != "" {
			fmt.Fprintf(&b, "**Evidence:**\n\n%s", fencedBlock(e))
		}
		if rep := strings.TrimSpace(f.Report); rep != "" {
			b.WriteString("**Detailed report:**\n\n")
			b.WriteString(mdSafeParagraph(rep))
			b.WriteString("\n\n")
		}
		b.WriteString(findingTrafficMarkdown(f, false))
		b.WriteString("---\n\n")
	}
	return b.String()
}

// SingleFindingMarkdown renders one finding as a standalone Markdown file (for one-file-per-finding archives).
func SingleFindingMarkdown(f *db.DBFinding, generatedAt time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# [%s] %s\n\n", mdSingleLine(strings.ToUpper(nz(f.Severity, "info"))), mdSingleLine(findingTitle(f)))
	if f.VulnClass != "" {
		fmt.Fprintf(&b, "- **Category**: %s\n", mdSingleLine(f.VulnClass))
	}
	fmt.Fprintf(&b, "- **Severity**: %s\n", mdSingleLine(nz(f.Severity, "info")))
	fmt.Fprintf(&b, "- **Status**: %s\n", mdSingleLine(nz(f.Status, "pending")))
	if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
		fmt.Fprintf(&b, "- **Task**: %s\n", mdSingleLine(desc))
	}
	fmt.Fprintf(&b, "- **Discovered**: %s\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **Generated**: %s\n\n", generatedAt.Format("2006-01-02 15:04:05"))
	if s := strings.TrimSpace(f.Summary); s != "" {
		fmt.Fprintf(&b, "## Overview\n\n%s\n\n", mdSafeParagraph(s))
	}
	if e := strings.TrimSpace(f.Evidence); e != "" {
		fmt.Fprintf(&b, "## Evidence\n\n%s", fencedBlock(e))
	}
	if rep := strings.TrimSpace(f.Report); rep != "" {
		b.WriteString("## Detailed report\n\n")
		b.WriteString(mdSafeParagraph(rep))
		b.WriteString("\n")
	}
	b.WriteString(findingTrafficMarkdown(f, true))
	return b.String()
}

// mdFence returns a Markdown code fence longer than any backtick run in
// content (minimum 3), so evidence text containing fences (e.g. a PoC pasted
// from another report) cannot terminate the enclosing block early and inject
// structure into the generated report.
func mdFence(content string) string {
	longest, run := 0, 0
	for _, r := range content {
		if r == '`' {
			run++
			if run > longest {
				longest = run
			}
		} else {
			run = 0
		}
	}
	n := longest + 1
	if n < 3 {
		n = 3
	}
	return strings.Repeat("`", n)
}

// fencedBlock renders content in a fenced code block whose fence cannot be
// terminated early by backticks inside the content.
func fencedBlock(content string) string {
	f := mdFence(content)
	return f + "\n" + content + "\n" + f + "\n\n"
}

// mdSingleLine collapses free text to a single line for headings and list
// items, escaping backslashes and backticks so the value cannot change the
// surrounding Markdown structure. Raw line breaks would otherwise let a
// field value inject new headings or list items into the generated report.
func mdSingleLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "`", "\\`")
	return s
}

// mdSafeParagraph escapes line-leading heading markers (ATX `#...` and
// setext `===`/`---` underlines) in free-text paragraphs so values cannot
// inject new sections into the generated report. Inline formatting, lists,
// and fenced code blocks inside the text are preserved.
func mdSafeParagraph(s string) string {
	lines := strings.Split(s, "\n")
	inFence := false
	for i, ln := range lines {
		t := strings.TrimLeft(ln, " \t")
		if strings.HasPrefix(t, "```") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		switch {
		case strings.HasPrefix(t, "#"):
			lines[i] = ln[:len(ln)-len(t)] + `\` + t
		case len(t) >= 3 && (strings.Trim(t, "=") == "" || strings.Trim(t, "-") == ""):
			// A setext underline would promote the previous line to a heading.
			lines[i] = ln[:len(ln)-len(t)] + `\` + t
		}
	}
	return strings.Join(lines, "\n")
}

// mdCodeSpan flattens free text for a backtick code span: whitespace is
// collapsed and backticks removed (escapes do not work inside code spans).
func mdCodeSpan(s string) string {
	return strings.ReplaceAll(strings.Join(strings.Fields(s), " "), "`", "")
}

var unsafeFilenameChars = regexp.MustCompile(`[^\p{Han}\p{L}\p{N}._-]+`)

// FindingFilename creates a safe .md filename for a single finding, such as
// `critical_SQL_injection_#123.md`. It removes path separators and control characters to prevent invalid ZIP paths.
func FindingFilename(f *db.DBFinding) string {
	sev := nz(f.Severity, "info")
	title := findingTitle(f)
	name := fmt.Sprintf("%s_%s_#%d", sev, title, f.ID)
	name = unsafeFilenameChars.ReplaceAllString(name, "_")
	name = strings.Trim(name, "._")
	if name == "" {
		name = fmt.Sprintf("finding_%d", f.ID)
	}
	// Defense in depth: strip another path layer to prevent ZIP Slip.
	name = path.Base(name)
	if len(name) > 120 {
		name = name[:120]
	}
	return name + ".md"
}

// FindingsCSV renders findings as CSV (with a UTF-8 BOM for correct Excel encoding).
// It omits long report/evidence text and includes only summary fields; export as Markdown/JSON for full text.
func FindingsCSV(fs []*db.DBFinding) []byte {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF") // UTF-8 BOM
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"ID", "Name", "Category", "Severity", "Status", "Task", "Discovered", "Summary", "Traffic Evidence Count", "Traffic Evidence IDs"})
	for _, f := range items {
		_ = w.Write([]string{
			fmt.Sprintf("%d", f.ID),
			findingTitle(f),
			f.VulnClass,
			nz(f.Severity, "info"),
			nz(f.Status, "pending"),
			f.TaskDescription,
			f.CreatedAt.Format("2006-01-02 15:04:05"),
			strings.TrimSpace(f.Summary),
			fmt.Sprint(len(f.TrafficBindings)), findingTrafficIDs(f),
		})
	}
	w.Flush()
	return buf.Bytes()
}

func findingTrafficIDs(f *db.DBFinding) string {
	ids := make([]string, 0, len(f.TrafficBindings))
	for _, b := range f.TrafficBindings {
		ids = append(ids, fmt.Sprint(b.ID))
	}
	return strings.Join(ids, ",")
}

func findingTrafficMarkdown(f *db.DBFinding, attachments bool) string {
	stale := f.Report != "" && f.EvidenceVersion != f.ReportEvidenceVersion
	if len(f.TrafficBindings) == 0 && !stale {
		return ""
	}
	var out strings.Builder
	out.WriteString("\n## Associated Traffic Evidence\n\n")
	fmt.Fprintf(&out, "Evidence version: %d; bindings: %d.\n\n", f.EvidenceVersion, len(f.TrafficBindings))
	if stale {
		out.WriteString("Evidence has changed; the detailed report needs updating.\n\n")
	}
	for i, b := range f.TrafficBindings {
		fmt.Fprintf(&out, "%d. **Evidence #%d · %s** — `%s %s`, status %d\n", i+1, b.ID, mdSingleLine(b.Role), mdCodeSpan(b.Snapshot.Method), strings.ReplaceAll(b.Snapshot.URL, "`", "%60"), b.Snapshot.Status)
		if b.Note != "" {
			fmt.Fprintf(&out, "   %s\n", strings.ReplaceAll(mdSafeParagraph(b.Note), "\n", "\n   "))
		}
		if attachments {
			fmt.Fprintf(&out, "   [Request](evidence/%d/%d/request.http) · [Response](evidence/%d/%d/response.http)\n", f.ID, b.ID, f.ID, b.ID)
		}
	}
	out.WriteString("\n")
	return out.String()
}
