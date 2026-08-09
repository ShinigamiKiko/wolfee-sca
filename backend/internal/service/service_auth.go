package service

import (
	"context"
	"errors"
	"strings"
	"time"

	"sca-go/internal/auth"
	"sca-go/internal/domain"
)

const minPasswordLen = 8

type UserDTO struct {
	ID                  int64      `json:"id"`
	Username            string     `json:"username"`
	Type                string     `json:"type"`
	Email               string     `json:"email,omitempty"`
	Fullname            string     `json:"fullname,omitempty"`
	Active              bool       `json:"active"`
	ForcePasswordChange bool       `json:"forcePasswordChange"`
	Permissions         []string   `json:"permissions"`
	Teams               []string   `json:"teams"`
	CreatedAt           time.Time  `json:"createdAt"`
	LastLogin           *time.Time `json:"lastLogin,omitempty"`
}

type LoginResult struct {
	Token               string  `json:"token,omitempty"`
	ForcePasswordChange bool    `json:"forcePasswordChange"`
	User                UserDTO `json:"user"`
}

func errUnauthorized(msg string) AppError { return AppError{Code: 401, Message: msg} }
func errForbidden(msg string) AppError    { return AppError{Code: 403, Message: msg} }

func (s *Service) Login(ctx context.Context, username, password string) (LoginResult, error) {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return LoginResult{}, errUnauthorized("invalid credentials")
	}
	if s.stores.Users == nil || s.tokens == nil {
		return LoginResult{}, errUnauthorized("authentication is not configured")
	}

	u, err := s.stores.Users.GetByUsername(ctx, username)
	if err != nil {
		return LoginResult{}, err
	}

	switch {
	case u != nil && u.Type == domain.UserTypeManaged:
		if !auth.CheckPassword(u.PasswordHash, password) {
			return LoginResult{}, errUnauthorized("invalid credentials")
		}
	case s.ldap != nil && (u == nil || u.Type == domain.UserTypeLDAP):
		info, lerr := s.ldap.Authenticate(username, password)
		if lerr != nil {
			if errors.Is(lerr, auth.ErrLDAPUserNotFound) || errors.Is(lerr, auth.ErrLDAPBadCredentials) {
				return LoginResult{}, errUnauthorized("invalid credentials")
			}
			return LoginResult{}, lerr
		}
		if u == nil {
			created, cerr := s.stores.Users.Create(ctx, domain.User{
				Username: username,
				Type:     domain.UserTypeLDAP,
				Email:    info.Mail,
				Fullname: info.Fullname,
				Active:   true,
			})
			if cerr != nil {
				return LoginResult{}, cerr
			}
			u = &created
		}
	default:
		return LoginResult{}, errUnauthorized("invalid credentials")
	}

	if !u.Active {
		return LoginResult{}, errUnauthorized("account is disabled")
	}

	_ = s.stores.Users.UpdateLastLogin(ctx, u.ID)

	token, err := s.tokens.Issue(u.ID, u.Username)
	if err != nil {
		return LoginResult{}, err
	}

	dto, err := s.userDTO(ctx, *u)
	if err != nil {
		return LoginResult{}, err
	}
	return LoginResult{Token: token, ForcePasswordChange: u.ForcePasswordChange, User: dto}, nil
}

func (s *Service) ChangePassword(ctx context.Context, userID int64, current, next string) error {
	if s.stores.Users == nil {
		return errUnauthorized("authentication is not configured")
	}
	u, err := s.stores.Users.GetByID(ctx, userID)
	if err != nil {
		return err
	}
	if u == nil {
		return errUnauthorized("invalid credentials")
	}
	if u.Type != domain.UserTypeManaged {
		return errForbidden("password is managed by the LDAP directory")
	}
	if !auth.CheckPassword(u.PasswordHash, current) {
		return errUnauthorized("current password is incorrect")
	}
	if len(next) < minPasswordLen {
		return ErrBadRequest("new password must be at least 8 characters")
	}
	if next == current {
		return ErrBadRequest("new password must differ from the current one")
	}
	hash, err := auth.HashPassword(next)
	if err != nil {
		return err
	}
	return s.stores.Users.UpdatePassword(ctx, userID, hash, false)
}

func (s *Service) Me(ctx context.Context) (UserDTO, error) {
	p := auth.PrincipalFrom(ctx)
	if p == nil || p.IsAPIKey || p.UserID == 0 {
		return UserDTO{}, errUnauthorized("no user session")
	}
	u, err := s.stores.Users.GetByID(ctx, p.UserID)
	if err != nil {
		return UserDTO{}, err
	}
	if u == nil {
		return UserDTO{}, errUnauthorized("no user session")
	}
	return s.userDTO(ctx, *u)
}

func (s *Service) PrincipalForUser(ctx context.Context, userID int64) (*auth.Principal, error) {
	if s.stores.Users == nil {
		return nil, errUnauthorized("authentication is not configured")
	}
	u, err := s.stores.Users.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if u == nil || !u.Active {
		return nil, errUnauthorized("invalid session")
	}
	perms, teamIDs, err := s.stores.Users.EffectivePermissions(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	return &auth.Principal{
		UserID:              u.ID,
		Username:            u.Username,
		TeamIDs:             teamIDs,
		Permissions:         permSet(perms),
		ForcePasswordChange: u.ForcePasswordChange,
	}, nil
}

func (s *Service) PrincipalForAPIKey(ctx context.Context, rawKey string) (*auth.Principal, error) {
	if s.stores.APIKeys == nil || s.stores.Teams == nil {
		return nil, errUnauthorized("invalid api key")
	}
	k, err := s.stores.APIKeys.GetByHash(ctx, auth.HashAPIKey(rawKey))
	if err != nil {
		return nil, err
	}
	if k == nil {
		return nil, errUnauthorized("invalid api key")
	}
	perms, err := s.stores.Teams.ListPermissions(ctx, k.TeamID)
	if err != nil {
		return nil, err
	}
	if k.LastUsed == nil || time.Since(*k.LastUsed) > time.Minute {
		_ = s.stores.APIKeys.TouchLastUsed(ctx, k.ID)
	}
	return &auth.Principal{
		Username:    "api-key:" + k.Prefix,
		IsAPIKey:    true,
		TeamIDs:     []int64{k.TeamID},
		Permissions: permSet(perms),
	}, nil
}

func (s *Service) LegacyAPIKey() string { return s.legacyAPIKey }

func (s *Service) VerifyToken(token string) (int64, string, error) {
	if s.tokens == nil {
		return 0, "", errUnauthorized("authentication is not configured")
	}
	return s.tokens.Verify(token)
}

func permSet(perms []string) map[auth.Permission]bool {
	m := make(map[auth.Permission]bool, len(perms))
	for _, p := range perms {
		m[auth.Permission(p)] = true
	}
	return m
}

func (s *Service) userDTO(ctx context.Context, u domain.User) (UserDTO, error) {
	perms, _, err := s.stores.Users.EffectivePermissions(ctx, u.ID)
	if err != nil {
		return UserDTO{}, err
	}
	var teamNames []string
	if s.stores.Teams != nil {
		teams, err := s.stores.Teams.ListTeamsForUser(ctx, u.ID)
		if err != nil {
			return UserDTO{}, err
		}
		for _, t := range teams {
			teamNames = append(teamNames, t.Name)
		}
	}
	if perms == nil {
		perms = []string{}
	}
	if teamNames == nil {
		teamNames = []string{}
	}
	return UserDTO{
		ID:                  u.ID,
		Username:            u.Username,
		Type:                string(u.Type),
		Email:               u.Email,
		Fullname:            u.Fullname,
		Active:              u.Active,
		ForcePasswordChange: u.ForcePasswordChange,
		Permissions:         perms,
		Teams:               teamNames,
		CreatedAt:           u.CreatedAt,
		LastLogin:           u.LastLogin,
	}, nil
}
