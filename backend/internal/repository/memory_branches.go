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

type MemProjectBranchRepo struct {
	mu   sync.RWMutex
	byID map[string]domain.ProjectBranch
}

func NewMemProjectBranchRepo() *MemProjectBranchRepo {
	return &MemProjectBranchRepo{byID: map[string]domain.ProjectBranch{}}
}

func (r *MemProjectBranchRepo) Create(_ context.Context, branch domain.ProjectBranch) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, b := range r.byID {
		if b.ProjectUUID == branch.ProjectUUID && strings.EqualFold(b.Name, branch.Name) {
			return fmt.Errorf("branch already exists")
		}
		if branch.IsDefault && b.ProjectUUID == branch.ProjectUUID && b.IsDefault {
			return fmt.Errorf("default branch already exists")
		}
	}
	r.byID[branch.UUID] = branch
	return nil
}

func (r *MemProjectBranchRepo) GetByID(_ context.Context, uuid string) (*domain.ProjectBranch, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	b, ok := r.byID[uuid]
	if !ok {
		return nil, fmt.Errorf("branch not found")
	}
	return &b, nil
}

func (r *MemProjectBranchRepo) GetByName(_ context.Context, projectUUID, name string) (*domain.ProjectBranch, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, b := range r.byID {
		if b.ProjectUUID == projectUUID && strings.EqualFold(b.Name, name) {
			bb := b
			return &bb, nil
		}
	}
	return nil, fmt.Errorf("branch not found")
}

func (r *MemProjectBranchRepo) GetDefault(_ context.Context, projectUUID string) (*domain.ProjectBranch, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, b := range r.byID {
		if b.ProjectUUID == projectUUID && b.IsDefault {
			bb := b
			return &bb, nil
		}
	}
	return nil, fmt.Errorf("default branch not found")
}

func (r *MemProjectBranchRepo) ListByProject(_ context.Context, projectUUID string) ([]domain.ProjectBranch, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]domain.ProjectBranch, 0)
	for _, b := range r.byID {
		if b.ProjectUUID == projectUUID {
			out = append(out, b)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDefault != out[j].IsDefault {
			return out[i].IsDefault
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func (r *MemProjectBranchRepo) Touch(_ context.Context, branchUUID string, at time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.byID[branchUUID]
	if !ok {
		return fmt.Errorf("branch not found")
	}
	b.LastActivityAt = at
	r.byID[branchUUID] = b
	return nil
}

func (r *MemProjectBranchRepo) Delete(_ context.Context, branchUUID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.byID[branchUUID]
	if !ok || b.IsDefault {
		return fmt.Errorf("branch not found or is default")
	}
	delete(r.byID, branchUUID)
	return nil
}

func (r *MemProjectBranchRepo) DeleteByProject(_ context.Context, projectUUID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, b := range r.byID {
		if b.ProjectUUID == projectUUID {
			delete(r.byID, id)
		}
	}
	return nil
}
