package repository

import (
	"context"
	"sort"
	"sync"

	"sca-go/internal/domain"
)

type MemComponentRepo struct {
	mu              sync.RWMutex
	data            []domain.Component
	activeBOMByProj map[string]string
}

func NewMemComponentRepo() *MemComponentRepo {
	return &MemComponentRepo{activeBOMByProj: map[string]string{}}
}

func (r *MemComponentRepo) SaveBatch(_ context.Context, cs []domain.Component) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(cs) > 0 {
		r.activeBOMByProj[cs[0].ProjectUUID] = cs[0].BOMUUID
	}
	r.data = append(r.data, cs...)
	return nil
}

func (r *MemComponentRepo) ListByProject(_ context.Context, projectUUID string) ([]domain.Component, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []domain.Component
	for _, c := range r.data {
		if c.ProjectUUID == projectUUID {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name == out[j].Name {
			return out[i].Version < out[j].Version
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func (r *MemComponentRepo) DeleteByBOM(_ context.Context, bomUUID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	filtered := make([]domain.Component, 0, len(r.data))
	projects := make(map[string]struct{})
	for _, c := range r.data {
		if c.BOMUUID != bomUUID {
			filtered = append(filtered, c)
			continue
		}
		projects[c.ProjectUUID] = struct{}{}
	}
	r.data = filtered
	for projectUUID := range projects {
		if r.activeBOMByProj[projectUUID] == bomUUID {
			delete(r.activeBOMByProj, projectUUID)
		}
	}
	return nil
}

func (r *MemComponentRepo) DeleteByProject(_ context.Context, projectUUID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	filtered := make([]domain.Component, 0, len(r.data))
	for _, c := range r.data {
		if c.ProjectUUID != projectUUID {
			filtered = append(filtered, c)
		}
	}
	r.data = filtered
	delete(r.activeBOMByProj, projectUUID)
	return nil
}
