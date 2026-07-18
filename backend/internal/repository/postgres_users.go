package repository

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"sca-go/internal/domain"
)

type PgUserRepo struct{ db *pgxpool.Pool }

func NewPgUserRepo(db *pgxpool.Pool) *PgUserRepo { return &PgUserRepo{db: db} }

const userCols = `id, username, COALESCE(password_hash,''), type, email, fullname,
       force_password_change, active, created_at, last_login`

func scanUser(row pgx.Row) (*domain.User, error) {
	u := &domain.User{}
	err := row.Scan(
		&u.ID, &u.Username, &u.PasswordHash, &u.Type, &u.Email, &u.Fullname,
		&u.ForcePasswordChange, &u.Active, &u.CreatedAt, &u.LastLogin,
	)
	if err != nil {
		if err == pgx.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	return u, nil
}

func (r *PgUserRepo) Create(ctx context.Context, u domain.User) (domain.User, error) {
	row := r.db.QueryRow(ctx, `
INSERT INTO users (username, password_hash, type, email, fullname, force_password_change, active)
VALUES ($1, NULLIF($2,''), $3, $4, $5, $6, $7)
RETURNING id, created_at`,
		u.Username, u.PasswordHash, u.Type, u.Email, u.Fullname, u.ForcePasswordChange, u.Active,
	)
	if err := row.Scan(&u.ID, &u.CreatedAt); err != nil {
		if strings.Contains(err.Error(), "duplicate key") {
			return u, fmt.Errorf("user %q already exists", u.Username)
		}
		return u, fmt.Errorf("create user: %w", err)
	}
	return u, nil
}

func (r *PgUserRepo) GetByID(ctx context.Context, id int64) (*domain.User, error) {
	return scanUser(r.db.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE id = $1`, id))
}

func (r *PgUserRepo) GetByUsername(ctx context.Context, username string) (*domain.User, error) {
	return scanUser(r.db.QueryRow(ctx,
		`SELECT `+userCols+` FROM users WHERE lower(username) = lower($1)`, username))
}

func (r *PgUserRepo) List(ctx context.Context) ([]domain.User, error) {
	rows, err := r.db.Query(ctx, `SELECT `+userCols+` FROM users ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.User
	for rows.Next() {
		u := domain.User{}
		if err := rows.Scan(
			&u.ID, &u.Username, &u.PasswordHash, &u.Type, &u.Email, &u.Fullname,
			&u.ForcePasswordChange, &u.Active, &u.CreatedAt, &u.LastLogin,
		); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (r *PgUserRepo) Update(ctx context.Context, u domain.User) error {
	_, err := r.db.Exec(ctx, `
UPDATE users SET email=$2, fullname=$3, active=$4, force_password_change=$5 WHERE id=$1`,
		u.ID, u.Email, u.Fullname, u.Active, u.ForcePasswordChange)
	return err
}

func (r *PgUserRepo) UpdatePassword(ctx context.Context, id int64, hash string, forceChange bool) error {
	_, err := r.db.Exec(ctx,
		`UPDATE users SET password_hash=$2, force_password_change=$3 WHERE id=$1`,
		id, hash, forceChange)
	return err
}

func (r *PgUserRepo) UpdateLastLogin(ctx context.Context, id int64) error {
	_, err := r.db.Exec(ctx, `UPDATE users SET last_login=NOW() WHERE id=$1`, id)
	return err
}

func (r *PgUserRepo) Delete(ctx context.Context, id int64) error {
	_, err := r.db.Exec(ctx, `DELETE FROM users WHERE id=$1`, id)
	return err
}

func (r *PgUserRepo) Count(ctx context.Context) (int, error) {
	var n int
	err := r.db.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func (r *PgUserRepo) SetPermissions(ctx context.Context, userID int64, perms []string) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM user_permissions WHERE user_id=$1`, userID); err != nil {
		return err
	}
	for _, p := range perms {
		if _, err := tx.Exec(ctx,
			`INSERT INTO user_permissions (user_id, permission) VALUES ($1,$2) ON CONFLICT DO NOTHING`,
			userID, p); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (r *PgUserRepo) ListPermissions(ctx context.Context, userID int64) ([]string, error) {
	rows, err := r.db.Query(ctx,
		`SELECT permission FROM user_permissions WHERE user_id=$1 ORDER BY permission`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (r *PgUserRepo) EffectivePermissions(ctx context.Context, userID int64) ([]string, []int64, error) {
	rows, err := r.db.Query(ctx, `
SELECT permission FROM user_permissions WHERE user_id = $1
UNION
SELECT tp.permission
FROM team_permissions tp
JOIN team_members tm ON tm.team_id = tp.team_id
WHERE tm.user_id = $1`, userID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var perms []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, nil, err
		}
		perms = append(perms, p)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}

	teamRows, err := r.db.Query(ctx, `SELECT team_id FROM team_members WHERE user_id=$1`, userID)
	if err != nil {
		return nil, nil, err
	}
	defer teamRows.Close()
	var teamIDs []int64
	for teamRows.Next() {
		var id int64
		if err := teamRows.Scan(&id); err != nil {
			return nil, nil, err
		}
		teamIDs = append(teamIDs, id)
	}
	return perms, teamIDs, teamRows.Err()
}

func (r *PgUserRepo) CountWithPermission(ctx context.Context, perm string) (int, error) {
	var n int
	err := r.db.QueryRow(ctx, `
SELECT COUNT(DISTINCT u.id) FROM users u
LEFT JOIN user_permissions up ON up.user_id = u.id AND up.permission = $1
LEFT JOIN team_members tm ON tm.user_id = u.id
LEFT JOIN team_permissions tp ON tp.team_id = tm.team_id AND tp.permission = $1
WHERE u.active AND (up.permission IS NOT NULL OR tp.permission IS NOT NULL)`, perm).Scan(&n)
	return n, err
}
