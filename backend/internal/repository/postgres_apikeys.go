package repository

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"sca-go/internal/domain"
)

type PgAPIKeyRepo struct{ db *pgxpool.Pool }

func NewPgAPIKeyRepo(db *pgxpool.Pool) *PgAPIKeyRepo { return &PgAPIKeyRepo{db: db} }

func (r *PgAPIKeyRepo) Create(ctx context.Context, k domain.APIKey) (domain.APIKey, error) {
	row := r.db.QueryRow(ctx, `
INSERT INTO api_keys (team_id, key_hash, prefix, comment)
VALUES ($1,$2,$3,$4) RETURNING id, created_at`,
		k.TeamID, k.KeyHash, k.Prefix, k.Comment)
	if err := row.Scan(&k.ID, &k.CreatedAt); err != nil {
		if strings.Contains(err.Error(), "duplicate key") {
			return k, fmt.Errorf("api key hash collision, retry")
		}
		return k, fmt.Errorf("create api key: %w", err)
	}
	return k, nil
}

func (r *PgAPIKeyRepo) GetByHash(ctx context.Context, hash string) (*domain.APIKey, error) {
	k := &domain.APIKey{}
	err := r.db.QueryRow(ctx, `
SELECT id, team_id, key_hash, prefix, comment, created_at, last_used
FROM api_keys WHERE key_hash = $1`, hash).Scan(
		&k.ID, &k.TeamID, &k.KeyHash, &k.Prefix, &k.Comment, &k.CreatedAt, &k.LastUsed)
	if err != nil {
		if err == pgx.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	return k, nil
}

func (r *PgAPIKeyRepo) List(ctx context.Context) ([]domain.APIKey, error) {
	rows, err := r.db.Query(ctx, `
SELECT id, team_id, key_hash, prefix, comment, created_at, last_used
FROM api_keys ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.APIKey
	for rows.Next() {
		k := domain.APIKey{}
		if err := rows.Scan(&k.ID, &k.TeamID, &k.KeyHash, &k.Prefix, &k.Comment, &k.CreatedAt, &k.LastUsed); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (r *PgAPIKeyRepo) Delete(ctx context.Context, id int64) error {
	_, err := r.db.Exec(ctx, `DELETE FROM api_keys WHERE id=$1`, id)
	return err
}

func (r *PgAPIKeyRepo) TouchLastUsed(ctx context.Context, id int64) error {
	_, err := r.db.Exec(ctx, `UPDATE api_keys SET last_used=NOW() WHERE id=$1`, id)
	return err
}
