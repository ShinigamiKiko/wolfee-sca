package service

import (
	"context"
	"strings"
	"time"

	"sca-go/internal/auth"
	"sca-go/internal/domain"
)

type CreateUserInput struct {
	Username    string   `json:"username"`
	Password    string   `json:"password"`
	Email       string   `json:"email"`
	Fullname    string   `json:"fullname"`
	Permissions []string `json:"permissions"`
	TeamIDs     []int64  `json:"teamIds"`
}

type UpdateUserInput struct {
	Email       *string  `json:"email"`
	Fullname    *string  `json:"fullname"`
	Active      *bool    `json:"active"`
	Permissions []string `json:"permissions"`
	TeamIDs     []int64  `json:"teamIds"`
	NewPassword *string  `json:"newPassword"`
	ForceChange *bool    `json:"forceChange"`
}

func (s *Service) AdminListUsers(ctx context.Context) ([]UserDTO, error) {
	users, err := s.stores.Users.List(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]UserDTO, 0, len(users))
	for _, u := range users {
		dto, err := s.userDTO(ctx, u)
		if err != nil {
			return nil, err
		}
		out = append(out, dto)
	}
	return out, nil
}

func (s *Service) AdminCreateUser(ctx context.Context, in CreateUserInput) (UserDTO, error) {
	in.Username = strings.TrimSpace(in.Username)
	if in.Username == "" {
		return UserDTO{}, ErrBadRequest("username is required")
	}
	if len(in.Password) < minPasswordLen {
		return UserDTO{}, ErrBadRequest("password must be at least 8 characters")
	}
	if err := validatePerms(in.Permissions); err != nil {
		return UserDTO{}, err
	}
	existing, err := s.stores.Users.GetByUsername(ctx, in.Username)
	if err != nil {
		return UserDTO{}, err
	}
	if existing != nil {
		return UserDTO{}, ErrConflict("user already exists")
	}
	hash, err := auth.HashPassword(in.Password)
	if err != nil {
		return UserDTO{}, err
	}
	u, err := s.stores.Users.Create(ctx, domain.User{
		Username:     in.Username,
		PasswordHash: hash,
		Type:         domain.UserTypeManaged,
		Email:        strings.TrimSpace(in.Email),
		Fullname:     strings.TrimSpace(in.Fullname),
		Active:       true,
	})
	if err != nil {
		return UserDTO{}, err
	}
	if len(in.Permissions) > 0 {
		if err := s.stores.Users.SetPermissions(ctx, u.ID, in.Permissions); err != nil {
			return UserDTO{}, err
		}
	}
	for _, teamID := range in.TeamIDs {
		if err := s.stores.Teams.AddMember(ctx, teamID, u.ID); err != nil {
			return UserDTO{}, err
		}
	}
	return s.userDTO(ctx, u)
}

func (s *Service) AdminUpdateUser(ctx context.Context, userID int64, in UpdateUserInput) (UserDTO, error) {
	u, err := s.stores.Users.GetByID(ctx, userID)
	if err != nil {
		return UserDTO{}, err
	}
	if u == nil {
		return UserDTO{}, ErrNotFound("user not found")
	}
	if err := validatePerms(in.Permissions); err != nil {
		return UserDTO{}, err
	}

	if err := s.guardLastAdmin(ctx, u, in); err != nil {
		return UserDTO{}, err
	}

	if in.Email != nil {
		u.Email = strings.TrimSpace(*in.Email)
	}
	if in.Fullname != nil {
		u.Fullname = strings.TrimSpace(*in.Fullname)
	}
	if in.Active != nil {
		u.Active = *in.Active
	}
	if in.ForceChange != nil {
		u.ForcePasswordChange = *in.ForceChange
	}
	if err := s.stores.Users.Update(ctx, *u); err != nil {
		return UserDTO{}, err
	}

	if in.NewPassword != nil {
		if u.Type != domain.UserTypeManaged {
			return UserDTO{}, ErrBadRequest("cannot set a password for an LDAP user")
		}
		if len(*in.NewPassword) < minPasswordLen {
			return UserDTO{}, ErrBadRequest("password must be at least 8 characters")
		}
		hash, err := auth.HashPassword(*in.NewPassword)
		if err != nil {
			return UserDTO{}, err
		}
		force := true
		if in.ForceChange != nil {
			force = *in.ForceChange
		}
		if err := s.stores.Users.UpdatePassword(ctx, userID, hash, force); err != nil {
			return UserDTO{}, err
		}
	}

	if in.Permissions != nil {
		if err := s.stores.Users.SetPermissions(ctx, userID, in.Permissions); err != nil {
			return UserDTO{}, err
		}
	}
	if in.TeamIDs != nil {
		current, err := s.stores.Teams.ListTeamsForUser(ctx, userID)
		if err != nil {
			return UserDTO{}, err
		}
		want := map[int64]bool{}
		for _, id := range in.TeamIDs {
			want[id] = true
		}
		for _, t := range current {
			if !want[t.ID] {
				if err := s.stores.Teams.RemoveMember(ctx, t.ID, userID); err != nil {
					return UserDTO{}, err
				}
			}
		}
		for id := range want {
			if err := s.stores.Teams.AddMember(ctx, id, userID); err != nil {
				return UserDTO{}, err
			}
		}
	}

	fresh, err := s.stores.Users.GetByID(ctx, userID)
	if err != nil || fresh == nil {
		return UserDTO{}, err
	}
	return s.userDTO(ctx, *fresh)
}

func (s *Service) AdminDeleteUser(ctx context.Context, userID int64) error {
	u, err := s.stores.Users.GetByID(ctx, userID)
	if err != nil {
		return err
	}
	if u == nil {
		return ErrNotFound("user not found")
	}
	if p := auth.PrincipalFrom(ctx); p != nil && p.UserID == userID {
		return ErrBadRequest("cannot delete your own account")
	}
	holds, err := s.userHoldsAccessManagement(ctx, u)
	if err != nil {
		return err
	}
	if holds {
		n, err := s.stores.Users.CountWithPermission(ctx, string(auth.AccessManagement))
		if err != nil {
			return err
		}
		if n <= 1 {
			return ErrConflict("cannot delete the last user with ACCESS_MANAGEMENT")
		}
	}
	return s.stores.Users.Delete(ctx, userID)
}

func (s *Service) guardLastAdmin(ctx context.Context, u *domain.User, in UpdateUserInput) error {
	holds, err := s.userHoldsAccessManagement(ctx, u)
	if err != nil || !holds {
		return err
	}
	deactivated := in.Active != nil && !*in.Active && u.Active
	permsDropped := in.Permissions != nil && !containsStr(in.Permissions, string(auth.AccessManagement))
	teamsChanged := in.TeamIDs != nil
	if !deactivated && !permsDropped && !teamsChanged {
		return nil
	}
	n, err := s.stores.Users.CountWithPermission(ctx, string(auth.AccessManagement))
	if err != nil {
		return err
	}
	if n > 1 {
		return nil
	}
	if deactivated {
		return ErrConflict("cannot deactivate the last user with ACCESS_MANAGEMENT")
	}
	stillDirect := false
	if in.Permissions != nil {
		stillDirect = containsStr(in.Permissions, string(auth.AccessManagement))
	} else {
		direct, err := s.stores.Users.ListPermissions(ctx, u.ID)
		if err != nil {
			return err
		}
		stillDirect = containsStr(direct, string(auth.AccessManagement))
	}
	if stillDirect {
		return nil
	}
	if in.TeamIDs != nil {
		for _, teamID := range in.TeamIDs {
			perms, err := s.stores.Teams.ListPermissions(ctx, teamID)
			if err != nil {
				return err
			}
			if containsStr(perms, string(auth.AccessManagement)) {
				return nil
			}
		}
		return ErrConflict("this change would remove the last user with ACCESS_MANAGEMENT")
	}
	teams, err := s.stores.Teams.ListTeamsForUser(ctx, u.ID)
	if err != nil {
		return err
	}
	for _, t := range teams {
		perms, err := s.stores.Teams.ListPermissions(ctx, t.ID)
		if err != nil {
			return err
		}
		if containsStr(perms, string(auth.AccessManagement)) {
			return nil
		}
	}
	return ErrConflict("this change would remove the last user with ACCESS_MANAGEMENT")
}

func (s *Service) userHoldsAccessManagement(ctx context.Context, u *domain.User) (bool, error) {
	perms, _, err := s.stores.Users.EffectivePermissions(ctx, u.ID)
	if err != nil {
		return false, err
	}
	return containsStr(perms, string(auth.AccessManagement)), nil
}

type TeamDTO struct {
	ID                       int64                      `json:"id"`
	Name                     string                     `json:"name"`
	Builtin                  bool                       `json:"builtin"`
	Permissions              []string                   `json:"permissions"`
	Members                  []UserDTO                  `json:"members,omitempty"`
	MemberCount              int                        `json:"memberCount"`
	KeyCount                 int                        `json:"keyCount"`
	ProjectPermissionCeiling []domain.ProjectPermission `json:"projectPermissionCeiling,omitempty"`
	CreatedAt                time.Time                  `json:"createdAt"`
}

func (s *Service) AdminListTeams(ctx context.Context) ([]TeamDTO, error) {
	teams, err := s.stores.Teams.List(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := s.stores.APIKeys.List(ctx)
	if err != nil {
		return nil, err
	}
	keyCount := map[int64]int{}
	for _, k := range keys {
		keyCount[k.TeamID]++
	}
	out := make([]TeamDTO, 0, len(teams))
	for _, t := range teams {
		perms, err := s.stores.Teams.ListPermissions(ctx, t.ID)
		if err != nil {
			return nil, err
		}
		members, err := s.stores.Teams.ListMembers(ctx, t.ID)
		if err != nil {
			return nil, err
		}
		memberDTOs := make([]UserDTO, 0, len(members))
		for _, m := range members {
			memberDTOs = append(memberDTOs, UserDTO{
				ID: m.ID, Username: m.Username, Type: string(m.Type),
				Email: m.Email, Fullname: m.Fullname, Active: m.Active,
			})
		}
		if perms == nil {
			perms = []string{}
		}
		out = append(out, TeamDTO{
			ID: t.ID, Name: t.Name, Builtin: t.Builtin,
			Permissions: perms, Members: memberDTOs,
			MemberCount: len(members), KeyCount: keyCount[t.ID],
			CreatedAt: t.CreatedAt,
		})
	}
	return out, nil
}

func (s *Service) AdminCreateTeam(ctx context.Context, name string, perms []string) (TeamDTO, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return TeamDTO{}, ErrBadRequest("team name is required")
	}
	if err := validatePerms(perms); err != nil {
		return TeamDTO{}, err
	}
	existing, err := s.stores.Teams.GetByName(ctx, name)
	if err != nil {
		return TeamDTO{}, err
	}
	if existing != nil {
		return TeamDTO{}, ErrConflict("team already exists")
	}
	t, err := s.stores.Teams.Create(ctx, domain.Team{Name: name})
	if err != nil {
		return TeamDTO{}, err
	}
	if len(perms) > 0 {
		if err := s.stores.Teams.SetPermissions(ctx, t.ID, perms); err != nil {
			return TeamDTO{}, err
		}
	}
	if perms == nil {
		perms = []string{}
	}
	return TeamDTO{ID: t.ID, Name: t.Name, Permissions: perms, CreatedAt: t.CreatedAt}, nil
}

type UpdateTeamInput struct {
	Name        *string  `json:"name"`
	Permissions []string `json:"permissions"`
	AddMember   *int64   `json:"addMember"`
	DropMember  *int64   `json:"dropMember"`
}

func (s *Service) AdminUpdateTeam(ctx context.Context, teamID int64, in UpdateTeamInput) error {
	t, err := s.stores.Teams.GetByID(ctx, teamID)
	if err != nil {
		return err
	}
	if t == nil {
		return ErrNotFound("team not found")
	}
	if err := validatePerms(in.Permissions); err != nil {
		return err
	}
	if in.Name != nil && strings.TrimSpace(*in.Name) != "" && *in.Name != t.Name {
		if t.Builtin {
			return ErrBadRequest("cannot rename a built-in team")
		}
		t.Name = strings.TrimSpace(*in.Name)
		if err := s.stores.Teams.Update(ctx, *t); err != nil {
			return err
		}
	}
	if in.Permissions != nil {
		if t.Builtin && !containsStr(in.Permissions, string(auth.AccessManagement)) {
			return ErrBadRequest("cannot remove ACCESS_MANAGEMENT from the built-in Administrators team")
		}
		if err := s.stores.Teams.SetPermissions(ctx, teamID, in.Permissions); err != nil {
			return err
		}
	}
	if in.AddMember != nil {
		if err := s.stores.Teams.AddMember(ctx, teamID, *in.AddMember); err != nil {
			return err
		}
	}
	if in.DropMember != nil {
		if err := s.stores.Teams.RemoveMember(ctx, teamID, *in.DropMember); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) AdminDeleteTeam(ctx context.Context, teamID int64) error {
	t, err := s.stores.Teams.GetByID(ctx, teamID)
	if err != nil {
		return err
	}
	if t == nil {
		return ErrNotFound("team not found")
	}
	if t.Builtin {
		return ErrBadRequest("cannot delete a built-in team")
	}
	return s.stores.Teams.Delete(ctx, teamID)
}

type APIKeyDTO struct {
	ID        int64      `json:"id"`
	TeamID    int64      `json:"teamId"`
	TeamName  string     `json:"teamName,omitempty"`
	Prefix    string     `json:"prefix"`
	Comment   string     `json:"comment,omitempty"`
	CreatedAt time.Time  `json:"createdAt"`
	LastUsed  *time.Time `json:"lastUsed,omitempty"`
	Key       string     `json:"key,omitempty"`
}

func (s *Service) AdminListAPIKeys(ctx context.Context) ([]APIKeyDTO, error) {
	keys, err := s.stores.APIKeys.List(ctx)
	if err != nil {
		return nil, err
	}
	teams, err := s.stores.Teams.List(ctx)
	if err != nil {
		return nil, err
	}
	names := map[int64]string{}
	for _, t := range teams {
		names[t.ID] = t.Name
	}
	out := make([]APIKeyDTO, 0, len(keys))
	for _, k := range keys {
		out = append(out, APIKeyDTO{
			ID: k.ID, TeamID: k.TeamID, TeamName: names[k.TeamID],
			Prefix: k.Prefix, Comment: k.Comment,
			CreatedAt: k.CreatedAt, LastUsed: k.LastUsed,
		})
	}
	return out, nil
}

func (s *Service) AdminCreateAPIKey(ctx context.Context, teamID int64, comment string) (APIKeyDTO, error) {
	t, err := s.stores.Teams.GetByID(ctx, teamID)
	if err != nil {
		return APIKeyDTO{}, err
	}
	if t == nil {
		return APIKeyDTO{}, ErrNotFound("team not found")
	}
	full, prefix, hash, err := auth.GenerateAPIKey()
	if err != nil {
		return APIKeyDTO{}, err
	}
	k, err := s.stores.APIKeys.Create(ctx, domain.APIKey{
		TeamID:  teamID,
		KeyHash: hash,
		Prefix:  prefix,
		Comment: strings.TrimSpace(comment),
	})
	if err != nil {
		return APIKeyDTO{}, err
	}
	return APIKeyDTO{
		ID: k.ID, TeamID: teamID, TeamName: t.Name,
		Prefix: prefix, Comment: k.Comment, CreatedAt: k.CreatedAt,
		Key: full,
	}, nil
}

func (s *Service) AdminDeleteAPIKey(ctx context.Context, id int64) error {
	return s.stores.APIKeys.Delete(ctx, id)
}

func (s *Service) AdminGetProjectACL(ctx context.Context, projectUUID string) ([]int64, error) {
	ids, err := s.stores.ACL.TeamsForProject(ctx, projectUUID)
	if err != nil {
		return nil, err
	}
	if ids == nil {
		ids = []int64{}
	}
	return ids, nil
}

func (s *Service) AdminSetProjectACL(ctx context.Context, projectUUID string, teamIDs []int64) error {
	ok, err := s.stores.Projects.Exists(ctx, projectUUID)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNotFound("project not found")
	}
	return s.stores.ACL.SetProjectTeams(ctx, projectUUID, teamIDs)
}

func validatePerms(perms []string) error {
	known := map[string]bool{}
	for _, p := range auth.AllPermissions() {
		known[string(p)] = true
	}
	for _, p := range perms {
		if !known[p] {
			return ErrBadRequest("unknown permission: " + p)
		}
	}
	return nil
}

func containsStr(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
