package repository

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"sca-go/internal/domain"
)

type MemUserRepo struct {
	mu     sync.RWMutex
	nextID int64
	byID   map[int64]domain.User
	perms  map[int64]map[string]bool
	shared *memAuthShared
}

type memAuthShared struct {
	mu          sync.RWMutex
	members     map[int64]map[int64]bool
	teamPerms   map[int64]map[string]bool
	memberOrder []int64
}

func newMemAuthShared() *memAuthShared {
	return &memAuthShared{
		members:   map[int64]map[int64]bool{},
		teamPerms: map[int64]map[string]bool{},
	}
}

func NewMemAuthStores() (*MemUserRepo, *MemTeamRepo) {
	shared := newMemAuthShared()
	users := &MemUserRepo{byID: map[int64]domain.User{}, perms: map[int64]map[string]bool{}, shared: shared}
	teams := &MemTeamRepo{byID: map[int64]domain.Team{}, users: users, shared: shared}
	return users, teams
}

func (r *MemUserRepo) Create(_ context.Context, u domain.User) (domain.User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, existing := range r.byID {
		if strings.EqualFold(existing.Username, u.Username) {
			return u, fmt.Errorf("user %q already exists", u.Username)
		}
	}
	r.nextID++
	u.ID = r.nextID
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now()
	}
	r.byID[u.ID] = u
	return u, nil
}

func (r *MemUserRepo) GetByID(_ context.Context, id int64) (*domain.User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	u, ok := r.byID[id]
	if !ok {
		return nil, nil
	}
	return &u, nil
}

func (r *MemUserRepo) GetByUsername(_ context.Context, username string) (*domain.User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, u := range r.byID {
		if strings.EqualFold(u.Username, username) {
			cp := u
			return &cp, nil
		}
	}
	return nil, nil
}

func (r *MemUserRepo) List(_ context.Context) ([]domain.User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]domain.User, 0, len(r.byID))
	for _, u := range r.byID {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (r *MemUserRepo) Update(_ context.Context, u domain.User) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	existing, ok := r.byID[u.ID]
	if !ok {
		return fmt.Errorf("user %d not found", u.ID)
	}
	existing.Email = u.Email
	existing.Fullname = u.Fullname
	existing.Active = u.Active
	existing.ForcePasswordChange = u.ForcePasswordChange
	r.byID[u.ID] = existing
	return nil
}

func (r *MemUserRepo) UpdatePassword(_ context.Context, id int64, hash string, forceChange bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.byID[id]
	if !ok {
		return fmt.Errorf("user %d not found", id)
	}
	u.PasswordHash = hash
	u.ForcePasswordChange = forceChange
	r.byID[id] = u
	return nil
}

func (r *MemUserRepo) UpdateLastLogin(_ context.Context, id int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.byID[id]
	if !ok {
		return fmt.Errorf("user %d not found", id)
	}
	now := time.Now()
	u.LastLogin = &now
	r.byID[id] = u
	return nil
}

func (r *MemUserRepo) Delete(_ context.Context, id int64) error {
	r.mu.Lock()
	delete(r.byID, id)
	delete(r.perms, id)
	r.mu.Unlock()

	r.shared.mu.Lock()
	for _, set := range r.shared.members {
		delete(set, id)
	}
	r.shared.mu.Unlock()
	return nil
}

func (r *MemUserRepo) Count(_ context.Context) (int, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.byID), nil
}

func (r *MemUserRepo) SetPermissions(_ context.Context, userID int64, perms []string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	set := map[string]bool{}
	for _, p := range perms {
		set[p] = true
	}
	r.perms[userID] = set
	return nil
}

func (r *MemUserRepo) ListPermissions(_ context.Context, userID int64) ([]string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return sortedKeys(r.perms[userID]), nil
}

func (r *MemUserRepo) EffectivePermissions(_ context.Context, userID int64) ([]string, []int64, error) {
	r.mu.RLock()
	set := map[string]bool{}
	for p := range r.perms[userID] {
		set[p] = true
	}
	r.mu.RUnlock()

	r.shared.mu.RLock()
	var teamIDs []int64
	for teamID, users := range r.shared.members {
		if users[userID] {
			teamIDs = append(teamIDs, teamID)
			for p := range r.shared.teamPerms[teamID] {
				set[p] = true
			}
		}
	}
	r.shared.mu.RUnlock()

	sort.Slice(teamIDs, func(i, j int) bool { return teamIDs[i] < teamIDs[j] })
	return sortedKeys(set), teamIDs, nil
}

func (r *MemUserRepo) CountWithPermission(ctx context.Context, perm string) (int, error) {
	r.mu.RLock()
	users := make([]domain.User, 0, len(r.byID))
	for _, u := range r.byID {
		users = append(users, u)
	}
	r.mu.RUnlock()

	n := 0
	for _, u := range users {
		if !u.Active {
			continue
		}
		perms, _, err := r.EffectivePermissions(ctx, u.ID)
		if err != nil {
			return 0, err
		}
		for _, p := range perms {
			if p == perm {
				n++
				break
			}
		}
	}
	return n, nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
