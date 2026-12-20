package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func (s *Store) StartCommandCapture(ctx context.Context, taskID int64, command, description string, windows []byte) (int64, error) {
	var id int64
	err := s.QueryRowContext(ctx, `
		INSERT INTO command_captures (task_id, command, description, windows)
		VALUES ($1, $2, $3, $4) RETURNING id`,
		taskID, command, description, windows).Scan(&id)
	return id, err
}

func (s *Store) FinishCommandCapture(ctx context.Context, id int64, evidenceID, sha256 string, outputOffset int64) error {
	res, err := s.ExecContext(ctx, `
		UPDATE command_captures
		SET evidence_id = $2, sha256 = $3, output_offset = $4, finished_at = clock_timestamp()
		WHERE id = $1 AND finished_at IS NULL`,
		id, evidenceID, sha256, outputOffset)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("command capture %d not found or already finished", id)
	}
	return nil
}

func (s *Store) RecordAgentInput(ctx context.Context, taskID int64, windows []byte) error {
	_, err := s.ExecContext(ctx, `INSERT INTO agent_inputs (task_id, windows) VALUES ($1, $2)`, taskID, windows)
	return err
}

func (s *Store) CommandCapture(ctx context.Context, taskID int64, evidenceID string) (*tools.CommandCapture, error) {
	c := tools.CommandCapture{EvidenceID: evidenceID}
	err := s.QueryRowContext(ctx, `
		SELECT id, command, description, sha256, output_offset, started_at, finished_at FROM command_captures
		WHERE task_id = $1 AND evidence_id = $2 AND finished_at IS NOT NULL`, taskID, evidenceID).
		Scan(&c.ID, &c.Command, &c.Description, &c.SHA256, &c.OutputOffset, &c.StartedAt, &c.FinishedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) EachCaptureInput(ctx context.Context, until time.Time, fn func(windows []byte)) error {
	rows, err := s.QueryContext(ctx, `
		SELECT windows FROM command_captures WHERE started_at <= $1
		UNION ALL
		SELECT windows FROM agent_inputs WHERE created_at <= $1`, until)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var windows []byte
		if err := rows.Scan(&windows); err != nil {
			return err
		}
		fn(windows)
	}
	return rows.Err()
}
