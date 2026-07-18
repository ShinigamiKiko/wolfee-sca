package repository

import (
	"context"
	"fmt"
	"sync"

	"sca-go/internal/domain"
)

type MemProjectRepo struct {
	mu    sync.RWMutex
	byID  map[string]domain.Project
	order []string
}

func NewMemProjectRepo() *MemProjectRepo {
	return &MemProjectRepo{byID: map[string]domain.Project{}}
}

func (r *MemProjectRepo) Create(_ context.Context, p domain.Project) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.byID[p.UUID]; ok {
		return fmt.Errorf("project %q already exists", p.UUID)
	}
	r.byID[p.UUID] = p
	r.order = append(r.order, p.UUID)
	return nil
}

func (r *MemProjectRepo) GetByID(_ context.Context, uuid string) (*domain.Project, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.byID[uuid]
	if !ok {
		return nil, fmt.Errorf("project %q not found", uuid)
	}
	return &p, nil
}

func (r *MemProjectRepo) List(_ context.Context) ([]domain.Project, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]domain.Project, 0, len(r.order))
	for _, id := range r.order {
		out = append(out, r.byID[id])
	}
	return out, nil
}

func (r *MemProjectRepo) Exists(_ context.Context, uuid string) (bool, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.byID[uuid]
	return ok, nil
}

func (r *MemProjectRepo) GetBySlug(_ context.Context, slug string) (*domain.Project, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, p := range r.byID {
		if p.Slug == slug {
			return &p, nil
		}
	}
	return nil, fmt.Errorf("project with slug %q not found", slug)
}

func (r *MemProjectRepo) ExistsBySlug(_ context.Context, slug string) (bool, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, p := range r.byID {
		if p.Slug == slug {
			return true, nil
		}
	}
	return false, nil
}

func (r *MemProjectRepo) ExistsByNameVersion(_ context.Context, name, version string) (bool, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, p := range r.byID {
		if strEqFold(p.Name, name) && strEqFold(p.Version, version) {
			return true, nil
		}
	}
	return false, nil
}

func (r *MemProjectRepo) Update(_ context.Context, p domain.Project) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.byID[p.UUID]; !ok {
		return fmt.Errorf("project %q not found", p.UUID)
	}
	r.byID[p.UUID] = p
	return nil
}

func (r *MemProjectRepo) Delete(_ context.Context, uuid string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.byID[uuid]; !ok {
		return fmt.Errorf("project %q not found", uuid)
	}
	delete(r.byID, uuid)
	newOrder := make([]string, 0, len(r.order))
	for _, id := range r.order {
		if id != uuid {
			newOrder = append(newOrder, id)
		}
	}
	r.order = newOrder
	return nil
}
