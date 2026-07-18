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

type MemTeamRepo struct {
	mu     sync.RWMutex
	nextID int64
	byID   map[int64]domain.Team
	users  *MemUserRepo
	shared *memAuthShared
}

func (r *MemTeamRepo) Create(_ context.Context, t domain.Team) (domain.Team, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, existing := range r.byID {
		if strings.EqualFold(existing.Name, t.Name) {
			return t, fmt.Errorf("team %q already exists", t.Name)
		}
	}
	r.nextID++
	t.ID = r.nextID
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now()
	}
	r.byID[t.ID] = t
	return t, nil
}

func (r *MemTeamRepo) GetByID(_ context.Context, id int64) (*domain.Team, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.byID[id]
	if !ok {
		return nil, nil
	}
	return &t, nil
}

func (r *MemTeamRepo) GetByName(_ context.Context, name string) (*domain.Team, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, t := range r.byID {
		if strings.EqualFold(t.Name, name) {
			cp := t
			return &cp, nil
		}
	}
	return nil, nil
}

func (r *MemTeamRepo) List(_ context.Context) ([]domain.Team, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]domain.Team, 0, len(r.byID))
	for _, t := range r.byID {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (r *MemTeamRepo) Update(_ context.Context, t domain.Team) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	existing, ok := r.byID[t.ID]
	if !ok {
		return fmt.Errorf("team %d not found", t.ID)
	}
	existing.Name = t.Name
	r.byID[t.ID] = existing
	return nil
}

func (r *MemTeamRepo) Delete(_ context.Context, id int64) error {
	r.mu.Lock()
	delete(r.byID, id)
	r.mu.Unlock()

	r.shared.mu.Lock()
	delete(r.shared.members, id)
	delete(r.shared.teamPerms, id)
	r.shared.mu.Unlock()
	return nil
}

func (r *MemTeamRepo) AddMember(_ context.Context, teamID, userID int64) error {
	r.shared.mu.Lock()
	defer r.shared.mu.Unlock()
	if r.shared.members[teamID] == nil {
		r.shared.members[teamID] = map[int64]bool{}
	}
	r.shared.members[teamID][userID] = true
	return nil
}

func (r *MemTeamRepo) RemoveMember(_ context.Context, teamID, userID int64) error {
	r.shared.mu.Lock()
	defer r.shared.mu.Unlock()
	delete(r.shared.members[teamID], userID)
	return nil
}

func (r *MemTeamRepo) ListMembers(ctx context.Context, teamID int64) ([]domain.User, error) {
	r.shared.mu.RLock()
	ids := make([]int64, 0, len(r.shared.members[teamID]))
	for id := range r.shared.members[teamID] {
		ids = append(ids, id)
	}
	r.shared.mu.RUnlock()
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	var out []domain.User
	for _, id := range ids {
		u, err := r.users.GetByID(ctx, id)
		if err != nil {
			return nil, err
		}
		if u != nil {
			out = append(out, *u)
		}
	}
	return out, nil
}

func (r *MemTeamRepo) ListTeamsForUser(_ context.Context, userID int64) ([]domain.Team, error) {
	r.shared.mu.RLock()
	var ids []int64
	for teamID, users := range r.shared.members {
		if users[userID] {
			ids = append(ids, teamID)
		}
	}
	r.shared.mu.RUnlock()
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []domain.Team
	for _, id := range ids {
		if t, ok := r.byID[id]; ok {
			out = append(out, t)
		}
	}
	return out, nil
}

func (r *MemTeamRepo) SetPermissions(_ context.Context, teamID int64, perms []string) error {
	r.shared.mu.Lock()
	defer r.shared.mu.Unlock()
	set := map[string]bool{}
	for _, p := range perms {
		set[p] = true
	}
	r.shared.teamPerms[teamID] = set
	return nil
}

func (r *MemTeamRepo) ListPermissions(_ context.Context, teamID int64) ([]string, error) {
	r.shared.mu.RLock()
	defer r.shared.mu.RUnlock()
	return sortedKeys(r.shared.teamPerms[teamID]), nil
}
