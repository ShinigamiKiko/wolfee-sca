package repository

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"sca-go/internal/domain"
)

type PgTeamRepo struct{ db *pgxpool.Pool }

func NewPgTeamRepo(db *pgxpool.Pool) *PgTeamRepo { return &PgTeamRepo{db: db} }

func scanTeam(row pgx.Row) (*domain.Team, error) {
	t := &domain.Team{}
	if err := row.Scan(&t.ID, &t.Name, &t.Builtin, &t.CreatedAt); err != nil {
		if err == pgx.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	return t, nil
}

func (r *PgTeamRepo) Create(ctx context.Context, t domain.Team) (domain.Team, error) {
	row := r.db.QueryRow(ctx,
		`INSERT INTO teams (name, builtin) VALUES ($1,$2) RETURNING id, created_at`,
		t.Name, t.Builtin)
	if err := row.Scan(&t.ID, &t.CreatedAt); err != nil {
		if strings.Contains(err.Error(), "duplicate key") {
			return t, fmt.Errorf("team %q already exists", t.Name)
		}
		return t, fmt.Errorf("create team: %w", err)
	}
	return t, nil
}

func (r *PgTeamRepo) GetByID(ctx context.Context, id int64) (*domain.Team, error) {
	return scanTeam(r.db.QueryRow(ctx,
		`SELECT id, name, builtin, created_at FROM teams WHERE id=$1`, id))
}

func (r *PgTeamRepo) GetByName(ctx context.Context, name string) (*domain.Team, error) {
	return scanTeam(r.db.QueryRow(ctx,
		`SELECT id, name, builtin, created_at FROM teams WHERE lower(name)=lower($1)`, name))
}

func (r *PgTeamRepo) List(ctx context.Context) ([]domain.Team, error) {
	rows, err := r.db.Query(ctx, `SELECT id, name, builtin, created_at FROM teams ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Team
	for rows.Next() {
		t := domain.Team{}
		if err := rows.Scan(&t.ID, &t.Name, &t.Builtin, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (r *PgTeamRepo) Update(ctx context.Context, t domain.Team) error {
	_, err := r.db.Exec(ctx, `UPDATE teams SET name=$2 WHERE id=$1`, t.ID, t.Name)
	if err != nil && strings.Contains(err.Error(), "duplicate key") {
		return fmt.Errorf("team %q already exists", t.Name)
	}
	return err
}

func (r *PgTeamRepo) Delete(ctx context.Context, id int64) error {
	_, err := r.db.Exec(ctx, `DELETE FROM teams WHERE id=$1`, id)
	return err
}

func (r *PgTeamRepo) AddMember(ctx context.Context, teamID, userID int64) error {
	_, err := r.db.Exec(ctx,
		`INSERT INTO team_members (team_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`,
		teamID, userID)
	return err
}

func (r *PgTeamRepo) RemoveMember(ctx context.Context, teamID, userID int64) error {
	_, err := r.db.Exec(ctx,
		`DELETE FROM team_members WHERE team_id=$1 AND user_id=$2`, teamID, userID)
	return err
}

func (r *PgTeamRepo) ListMembers(ctx context.Context, teamID int64) ([]domain.User, error) {
	rows, err := r.db.Query(ctx, `
SELECT u.id, u.username, COALESCE(u.password_hash,''), u.type, u.email, u.fullname,
       u.force_password_change, u.active, u.created_at, u.last_login
FROM users u JOIN team_members tm ON tm.user_id = u.id
WHERE tm.team_id = $1 ORDER BY u.id ASC`, teamID)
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

func (r *PgTeamRepo) ListTeamsForUser(ctx context.Context, userID int64) ([]domain.Team, error) {
	rows, err := r.db.Query(ctx, `
SELECT t.id, t.name, t.builtin, t.created_at
FROM teams t JOIN team_members tm ON tm.team_id = t.id
WHERE tm.user_id = $1 ORDER BY t.id ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Team
	for rows.Next() {
		t := domain.Team{}
		if err := rows.Scan(&t.ID, &t.Name, &t.Builtin, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (r *PgTeamRepo) SetPermissions(ctx context.Context, teamID int64, perms []string) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM team_permissions WHERE team_id=$1`, teamID); err != nil {
		return err
	}
	for _, p := range perms {
		if _, err := tx.Exec(ctx,
			`INSERT INTO team_permissions (team_id, permission) VALUES ($1,$2) ON CONFLICT DO NOTHING`,
			teamID, p); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (r *PgTeamRepo) ListPermissions(ctx context.Context, teamID int64) ([]string, error) {
	rows, err := r.db.Query(ctx,
		`SELECT permission FROM team_permissions WHERE team_id=$1 ORDER BY permission`, teamID)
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
