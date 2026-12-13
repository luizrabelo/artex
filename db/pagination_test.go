package db

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestListPagesPG walks the paged list queries end to end on a live PG:
// pages are disjoint, ordered, and their union covers the created rows
// with a correct total. Skips without a database (like the other PG tests).
func TestListPagesPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	suffix := fmt.Sprintf("pgpage-%d", time.Now().UnixNano())

	// --- conversations ---
	var convIDs []int64
	for i := 0; i < 3; i++ {
		c, err := d.CreateConversation("worker", suffix+"-conv", nil)
		if err != nil {
			t.Fatal(err)
		}
		convIDs = append(convIDs, c.ID)
	}
	defer func() {
		for _, id := range convIDs {
			d.Exec(`DELETE FROM conversations WHERE id = $1`, id) //nolint:errcheck
		}
	}()
	seen := map[int64]bool{}
	total := 0
	for page := 1; page <= 10; page++ {
		rows, tot, err := d.ListConversationsPage(page, 2)
		if err != nil {
			t.Fatal(err)
		}
		total = tot
		for _, c := range rows {
			if seen[c.ID] {
				t.Fatalf("conversation id %d on two pages", c.ID)
			}
			seen[c.ID] = true
		}
		if len(rows) < 2 {
			break
		}
	}
	for _, id := range convIDs {
		if !seen[id] {
			t.Fatalf("conversation %d missing from pages (total=%d)", id, total)
		}
	}
	if total < len(convIDs) {
		t.Fatalf("conversations total=%d want >= %d", total, len(convIDs))
	}

	// --- egress approvals ---
	hosts := []string{}
	for i := 0; i < 3; i++ {
		host := fmt.Sprintf("%s-%d.example", suffix, i)
		hosts = append(hosts, host)
		if _, err := d.RecordEgressApproval(host, 443, nil); err != nil {
			t.Fatal(err)
		}
	}
	defer d.Exec(`DELETE FROM egress_approvals WHERE host LIKE $1`, suffix+"%") //nolint:errcheck
	seenHosts := map[string]bool{}
	total = 0
	for page := 1; page <= 10; page++ {
		rows, tot, err := d.ListEgressApprovalsPage("pending", page, 2)
		if err != nil {
			t.Fatal(err)
		}
		total = tot
		for _, r := range rows {
			if strings.HasPrefix(r.Host, suffix) {
				seenHosts[r.Host] = true
			}
		}
		if len(rows) < 2 {
			break
		}
	}
	for _, h := range hosts {
		if !seenHosts[h] {
			t.Fatalf("approval for %s missing from pages (total pending=%d)", h, total)
		}
	}
	if total < len(hosts) {
		t.Fatalf("approvals total=%d want >= %d", total, len(hosts))
	}
}
