package repository

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type PgSecretsRepo struct{ db *pgxpool.Pool }

func NewPgSecretsRepo(db *pgxpool.Pool) *PgSecretsRepo { return &PgSecretsRepo{db: db} }

func (r *PgSecretsRepo) Get(ctx context.Context, key string) (string, error) {
	var v string
	err := r.db.QueryRow(ctx, `SELECT value FROM system_secrets WHERE key=$1`, key).Scan(&v)
	if err != nil {
		if err == pgx.ErrNoRows {
			return "", nil
		}
		return "", err
	}
	return v, nil
}

func (r *PgSecretsRepo) Set(ctx context.Context, key, value string) error {
	_, err := r.db.Exec(ctx, `
INSERT INTO system_secrets (key, value) VALUES ($1,$2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, key, value)
	return err
}
