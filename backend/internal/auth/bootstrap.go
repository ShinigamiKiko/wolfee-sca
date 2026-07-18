package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"

	"sca-go/internal/domain"
)

const AdminTeamName = "Administrators"

const DefaultAdminPassword = "admin"

const jwtSecretKey = "jwt_secret"

type bootstrapUserStore interface {
	Count(ctx context.Context) (int, error)
	Create(ctx context.Context, u domain.User) (domain.User, error)
}

type bootstrapTeamStore interface {
	GetByName(ctx context.Context, name string) (*domain.Team, error)
	Create(ctx context.Context, t domain.Team) (domain.Team, error)
	AddMember(ctx context.Context, teamID, userID int64) error
	SetPermissions(ctx context.Context, teamID int64, perms []string) error
}

type secretsStore interface {
	Get(ctx context.Context, key string) (string, error)
	Set(ctx context.Context, key, value string) error
}

func EnsureAdmin(ctx context.Context, users bootstrapUserStore, teams bootstrapTeamStore, adminPassword string, logger *log.Logger) error {
	n, err := users.Count(ctx)
	if err != nil {
		return fmt.Errorf("auth bootstrap: count users: %w", err)
	}
	if n > 0 {
		return nil
	}

	pw := adminPassword
	forceChange := false
	if pw == "" {
		pw = DefaultAdminPassword
		forceChange = true
	}
	hash, err := HashPassword(pw)
	if err != nil {
		return fmt.Errorf("auth bootstrap: hash password: %w", err)
	}

	u, err := users.Create(ctx, domain.User{
		Username:            "admin",
		PasswordHash:        hash,
		Type:                domain.UserTypeManaged,
		Fullname:            "Administrator",
		ForcePasswordChange: forceChange,
		Active:              true,
	})
	if err != nil {
		return fmt.Errorf("auth bootstrap: create admin: %w", err)
	}

	team, err := teams.GetByName(ctx, AdminTeamName)
	if err != nil {
		return fmt.Errorf("auth bootstrap: lookup %s team: %w", AdminTeamName, err)
	}
	if team == nil {
		t, err := teams.Create(ctx, domain.Team{Name: AdminTeamName, Builtin: true})
		if err != nil {
			return fmt.Errorf("auth bootstrap: create %s team: %w", AdminTeamName, err)
		}
		perms := make([]string, 0, len(AllPermissions()))
		for _, p := range AllPermissions() {
			perms = append(perms, string(p))
		}
		if err := teams.SetPermissions(ctx, t.ID, perms); err != nil {
			return fmt.Errorf("auth bootstrap: grant permissions: %w", err)
		}
		team = &t
	}
	if err := teams.AddMember(ctx, team.ID, u.ID); err != nil {
		return fmt.Errorf("auth bootstrap: add admin to team: %w", err)
	}

	if forceChange {
		logger.Printf("[auth] created default admin user (username=admin, password=admin) — CHANGE THE PASSWORD on first login")
	} else {
		logger.Printf("[auth] created default admin user (username=admin) with password from WOLFEE_ADMIN_PASSWORD")
	}
	return nil
}

func EnsureJWTSecret(ctx context.Context, secrets secretsStore, envSecret string, logger *log.Logger) ([]byte, error) {
	if envSecret != "" {
		return []byte(envSecret), nil
	}
	if secrets != nil {
		existing, err := secrets.Get(ctx, jwtSecretKey)
		if err != nil {
			return nil, fmt.Errorf("auth bootstrap: read jwt secret: %w", err)
		}
		if existing != "" {
			return []byte(existing), nil
		}
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("auth bootstrap: generate jwt secret: %w", err)
	}
	generated := hex.EncodeToString(buf)
	if secrets == nil {
		logger.Printf("[auth] WARNING: no secret store available — JWT secret is ephemeral, sessions will not survive a restart")
		return []byte(generated), nil
	}
	if err := secrets.Set(ctx, jwtSecretKey, generated); err != nil {
		return nil, fmt.Errorf("auth bootstrap: persist jwt secret: %w", err)
	}
	logger.Printf("[auth] generated and persisted a new JWT signing secret (set WOLFEE_JWT_SECRET to manage it explicitly)")
	return []byte(generated), nil
}
