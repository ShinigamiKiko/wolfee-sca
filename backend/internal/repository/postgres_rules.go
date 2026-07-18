package repository

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"sca-go/internal/domain"
)

type PgRulesRepo struct{ db *pgxpool.Pool }

func NewPgRulesRepo(db *pgxpool.Pool) *PgRulesRepo { return &PgRulesRepo{db: db} }

func (r *PgRulesRepo) Get(ctx context.Context) (domain.RulesConfig, error) {
	var raw []byte
	err := r.db.QueryRow(ctx, `SELECT config FROM rules_config WHERE id=1`).Scan(&raw)
	if err != nil {
		if err == pgx.ErrNoRows {
			return domain.DefaultRulesConfig(), nil
		}
		return domain.RulesConfig{}, err
	}
	var cfg domain.RulesConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return domain.RulesConfig{}, fmt.Errorf("unmarshal rules: %w", err)
	}
	return cfg, nil
}

func (r *PgRulesRepo) Save(ctx context.Context, cfg domain.RulesConfig) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	_, err = r.db.Exec(ctx, `
INSERT INTO rules_config (id, config, updated_at) VALUES (1, $1, NOW())
ON CONFLICT (id) DO UPDATE SET config=$1, updated_at=NOW()`, raw)
	return err
}

func (r *PgRulesRepo) GetForProject(ctx context.Context, projectUUID string) (domain.RulesConfig, error) {
	var raw []byte
	err := r.db.QueryRow(ctx,
		`SELECT config FROM project_rules_config WHERE project_uuid=$1`, projectUUID).Scan(&raw)
	if err != nil {
		if err == pgx.ErrNoRows {
			return domain.RulesConfig{}, fmt.Errorf("no project rules")
		}
		return domain.RulesConfig{}, err
	}
	var cfg domain.RulesConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return domain.RulesConfig{}, err
	}
	return cfg, nil
}

func (r *PgRulesRepo) SaveForProject(ctx context.Context, projectUUID string, cfg domain.RulesConfig) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	_, err = r.db.Exec(ctx, `
INSERT INTO project_rules_config (project_uuid, config, updated_at) VALUES ($1,$2,NOW())
ON CONFLICT (project_uuid) DO UPDATE SET config=$2, updated_at=NOW()`, projectUUID, raw)
	return err
}
