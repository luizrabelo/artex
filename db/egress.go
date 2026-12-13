package db

// Target-gate storage: operator-approved egress scope entries and
// denied-host approval requests (see migrations/0002_target_gate.sql).
// Scope rows are written only by the step-up-gated HTTP API (server layer);
// the traffic proxy reads the union through ListAllEgressScope.

import (
	"database/sql"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// EgressScopeEntry is one approved egress allowance. TaskID nil = global.
type EgressScopeEntry struct {
	ID        int64      `json:"id"`
	TaskID    *int64     `json:"task_id,omitempty"`
	Kind      string     `json:"kind"` // domain | suffix | cidr | ip
	Value     string     `json:"value"`
	Port      int        `json:"port"` // 0 = any port
	Note      string     `json:"note"`
	CreatedBy string     `json:"created_by"`
	CreatedAt *time.Time `json:"created_at,omitempty"`
}

// EgressApproval is a recorded denied-host request awaiting an operator
// decision (created automatically by the proxy on gate denials).
type EgressApproval struct {
	ID          int64      `json:"id"`
	Host        string     `json:"host"`
	Port        int        `json:"port"`
	Status      string     `json:"status"` // pending | approved | rejected
	TaskID      *int64     `json:"task_id,omitempty"`
	RequestedBy string     `json:"requested_by"`
	DecidedBy   string     `json:"decided_by,omitempty"`
	DecidedAt   *time.Time `json:"decided_at,omitempty"`
	CreatedAt   *time.Time `json:"created_at,omitempty"`
}

// NormalizeEgressValue validates and canonicalizes one scope value for its
// kind: domains lowercased without trailing dot, suffixes normalized to a
// leading dot, CIDRs canonicalized, IPs canonicalized. It rejects empty
// values and anything that is not a well-formed host/IP/CIDR.
func NormalizeEgressValue(kind, value string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(value), ".")))
	if v == "" {
		return "", fmt.Errorf("value is required")
	}
	switch kind {
	case "domain":
		if !validHostname(v) {
			return "", fmt.Errorf("invalid domain %q", value)
		}
		return v, nil
	case "suffix":
		v = strings.TrimPrefix(v, "*.")
		if !strings.HasPrefix(v, ".") {
			v = "." + v
		}
		if !validHostname(v[1:]) {
			return "", fmt.Errorf("invalid domain suffix %q", value)
		}
		return v, nil
	case "cidr":
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return "", fmt.Errorf("invalid CIDR %q: %v", value, err)
		}
		return p.Masked().String(), nil
	case "ip":
		a, err := netip.ParseAddr(v)
		if err != nil {
			return "", fmt.Errorf("invalid IP %q: %v", value, err)
		}
		return a.Unmap().String(), nil
	default:
		return "", fmt.Errorf("kind must be domain, suffix, cidr or ip")
	}
}

func validHostname(h string) bool {
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	// An IP literal is not a domain entry (use kind=ip/cidr).
	if net.ParseIP(h) != nil {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i, r := range label {
			ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-'
			if i == 0 || i == len(label)-1 {
				ok = (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
			}
			if !ok {
				return false
			}
		}
	}
	return true
}

const egressScopeCols = `id, task_id, kind, value, port, note, created_by, created_at`

func scanEgressScope(rows *sql.Rows) ([]EgressScopeEntry, error) {
	var out []EgressScopeEntry
	for rows.Next() {
		var e EgressScopeEntry
		if err := rows.Scan(&e.ID, &e.TaskID, &e.Kind, &e.Value, &e.Port, &e.Note, &e.CreatedBy, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListEgressScope returns one task's entries plus the global ones.
func (d *DB) ListEgressScope(taskID int64) ([]EgressScopeEntry, error) {
	rows, err := d.Query(`SELECT `+egressScopeCols+` FROM task_egress_scope
		WHERE task_id = $1 OR task_id IS NULL ORDER BY kind, value, port`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanEgressScope(rows)
}

// ListAllEgressScope returns every entry (the shared-proxy union view).
func (d *DB) ListAllEgressScope() ([]EgressScopeEntry, error) {
	rows, err := d.Query(`SELECT ` + egressScopeCols + ` FROM task_egress_scope ORDER BY kind, value, port`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanEgressScope(rows)
}

// AddEgressScope inserts an entry (idempotent on the unique tuple) and
// returns its id. The value is normalized/validated first.
func (d *DB) AddEgressScope(taskID *int64, kind, value string, port int, note, createdBy string) (int64, error) {
	nv, err := NormalizeEgressValue(kind, value)
	if err != nil {
		return 0, err
	}
	if port < 0 || port > 65535 {
		return 0, fmt.Errorf("port must be between 0 and 65535")
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO task_egress_scope(task_id, kind, value, port, note, created_by)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (COALESCE(task_id, 0), kind, value, port) DO NOTHING
RETURNING id`, taskID, kind, nv, port, note, createdBy).Scan(&id)
	if err == sql.ErrNoRows {
		// Already present — return the existing id.
		err = d.QueryRow(`SELECT id FROM task_egress_scope
			WHERE COALESCE(task_id,0) = COALESCE($1,0) AND kind = $2 AND value = $3 AND port = $4`,
			taskID, kind, nv, port).Scan(&id)
		if err != nil {
			return 0, err
		}
		return id, nil
	}
	return id, err
}

// DeleteEgressScope removes one entry by id (revocation is immediate: the
// proxy snapshot refreshes within seconds, see server gate cache).
func (d *DB) DeleteEgressScope(id int64) (bool, error) {
	res, err := d.Exec(`DELETE FROM task_egress_scope WHERE id = $1`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

const egressApprovalCols = `id, host, port, status, task_id, requested_by, decided_by, decided_at, created_at`

func scanEgressApprovals(rows *sql.Rows) ([]EgressApproval, error) {
	var out []EgressApproval
	for rows.Next() {
		var a EgressApproval
		if err := rows.Scan(&a.ID, &a.Host, &a.Port, &a.Status, &a.TaskID, &a.RequestedBy, &a.DecidedBy, &a.DecidedAt, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// RecordEgressApproval records a denied host:port once (pending-unique).
// Returns true when a new pending row was created.
func (d *DB) RecordEgressApproval(host string, port int, taskID *int64) (bool, error) {
	res, err := d.Exec(`
INSERT INTO egress_approvals(host, port, task_id, requested_by)
VALUES ($1, $2, $3, 'proxy')
ON CONFLICT (host, port) WHERE status = 'pending' DO NOTHING`,
		strings.ToLower(host), port, taskID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ListEgressApprovalsPage returns one page (newest first) plus the total
// matching count; status "" matches all. Unlike ListEgressApprovals this
// never silently truncates: callers walk pages until total is covered.
func (d *DB) ListEgressApprovalsPage(status string, page, size int) ([]EgressApproval, int, error) {
	if page < 1 {
		page = 1
	}
	if size < 1 {
		size = 50
	}
	if size > 500 {
		size = 500
	}
	where := ""
	var args []any
	var total int
	if status != "" {
		where = ` WHERE status = $1`
		args = append(args, status)
		if err := d.QueryRow(`SELECT count(*) FROM egress_approvals WHERE status = $1`, status).Scan(&total); err != nil {
			return nil, 0, err
		}
	} else {
		if err := d.QueryRow(`SELECT count(*) FROM egress_approvals`).Scan(&total); err != nil {
			return nil, 0, err
		}
	}
	args = append(args, size, (page-1)*size)
	q := fmt.Sprintf(`SELECT %s FROM egress_approvals%s ORDER BY created_at DESC, id DESC LIMIT $%d OFFSET $%d`,
		egressApprovalCols, where, len(args)-1, len(args))
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out, err := scanEgressApprovals(rows)
	if err != nil {
		return nil, 0, err
	}
	if out == nil {
		out = []EgressApproval{}
	}
	return out, total, nil
}

// ListEgressApprovals returns approvals, newest first; status "" = all.
func (d *DB) ListEgressApprovals(status string) ([]EgressApproval, error) {
	q := `SELECT ` + egressApprovalCols + ` FROM egress_approvals`
	var rows *sql.Rows
	var err error
	if status != "" {
		rows, err = d.Query(q+` WHERE status = $1 ORDER BY created_at DESC LIMIT 200`, status)
	} else {
		rows, err = d.Query(q + ` ORDER BY created_at DESC LIMIT 200`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanEgressApprovals(rows)
}

// DecideEgressApproval marks a pending request approved/rejected. On
// approval a scope entry is created (kind derived from the host: ip for
// literals, domain otherwise). The entry's task is taskID when given,
// global when forceGlobal is set, and otherwise the request's own task
// (itself possibly global). The derived entry follows the denied request.
func (d *DB) DecideEgressApproval(id int64, approve bool, taskID *int64, forceGlobal bool, decidedBy string) error {
	var host string
	var port int
	var reqTask *int64
	err := d.QueryRow(`SELECT host, port, task_id FROM egress_approvals WHERE id = $1 AND status = 'pending'`, id).
		Scan(&host, &port, &reqTask)
	if err != nil {
		if err == sql.ErrNoRows {
			return fmt.Errorf("approval request not found or already decided")
		}
		return err
	}
	status := "rejected"
	if approve {
		status = "approved"
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE egress_approvals SET status = $1, decided_by = $2, decided_at = now() WHERE id = $3`,
		status, decidedBy, id); err != nil {
		return err
	}
	if approve {
		target := taskID
		if forceGlobal {
			target = nil
		} else if target == nil {
			target = reqTask
		}
		kind := "domain"
		value := host
		if ip, perr := netip.ParseAddr(host); perr == nil {
			kind, value = "ip", ip.Unmap().String()
		}
		if _, err := tx.Exec(`
INSERT INTO task_egress_scope(task_id, kind, value, port, note, created_by)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (COALESCE(task_id, 0), kind, value, port) DO NOTHING`,
			target, kind, value, port, fmt.Sprintf("approved via egress request #%d", id), decidedBy); err != nil {
			return err
		}
	}
	return tx.Commit()
}
