package db

// ToolObservation is one recorded catalog-tool invocation inside an
// exploration: the call input and the result text, capped by the writer.
// Facts quote lines from tool output as evidence; the observation log is
// what lets record_fact tie a fact to the output it claims to quote and
// lets prove_goal re-check that tie later.
type ToolObservation struct {
	ID            int64  `json:"id"`
	ToolKey       string `json:"tool_key"`
	InputText     string `json:"input_text"`
	OutputText    string `json:"output_text"`
	ExplorationID int64  `json:"exploration_id,omitempty"`
}

// InsertToolObservation appends one observation row for an exploration.
// Callers treat recording as best-effort (the observed tool already ran);
// the input/output caps are the caller's responsibility.
func (d *DB) InsertToolObservation(explorationID int64, toolKey, inputText, outputText string) error {
	_, err := d.Exec(`
INSERT INTO tool_observations(exploration_id, tool_key, input_text, output_text)
VALUES ($1, $2, $3, $4)`,
		explorationID, toolKey, inputText, outputText)
	return err
}

// ListToolObservations returns the most recent observations of this
// exploration in chronological order (oldest first), capped at limit.
func (s *ExplorationStore) ListToolObservations(limit int) ([]ToolObservation, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := s.db.Query(`
SELECT id, tool_key, input_text, output_text FROM (
    SELECT id, tool_key, input_text, output_text
    FROM tool_observations WHERE exploration_id=$1 ORDER BY id DESC LIMIT $2
) recent ORDER BY id ASC`, s.expID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ToolObservation
	for rows.Next() {
		var o ToolObservation
		if err := rows.Scan(&o.ID, &o.ToolKey, &o.InputText, &o.OutputText); err != nil {
			return nil, err
		}
		o.ExplorationID = s.expID
		out = append(out, o)
	}
	return out, rows.Err()
}

// GetToolObservation loads one observation by ID within this exploration.
func (s *ExplorationStore) GetToolObservation(id int64) (*ToolObservation, error) {
	var o ToolObservation
	err := s.db.QueryRow(`
SELECT id, tool_key, input_text, output_text FROM tool_observations
WHERE id=$1 AND exploration_id=$2`, id, s.expID).Scan(&o.ID, &o.ToolKey, &o.InputText, &o.OutputText)
	if err != nil {
		return nil, err
	}
	o.ExplorationID = s.expID
	return &o, nil
}
