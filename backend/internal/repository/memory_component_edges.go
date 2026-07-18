package repository

import (
	"context"
	"sync"

	"sca-go/internal/domain"
)

type MemComponentEdgeRepo struct {
	mu    sync.RWMutex
	edges []domain.ComponentEdge
}

func NewMemComponentEdgeRepo() *MemComponentEdgeRepo {
	return &MemComponentEdgeRepo{}
}

func (r *MemComponentEdgeRepo) SaveBatch(_ context.Context, edges []domain.ComponentEdge) error {
	if len(edges) == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	seen := make(map[string]bool, len(r.edges)+len(edges))
	for _, e := range r.edges {
		seen[e.BOMUUID+"|"+e.ParentPurl+"|"+e.ChildPurl] = true
	}
	for _, e := range edges {
		if e.ParentPurl == "" || e.ChildPurl == "" || e.BOMUUID == "" {
			continue
		}
		k := e.BOMUUID + "|" + e.ParentPurl + "|" + e.ChildPurl
		if seen[k] {
			continue
		}
		seen[k] = true
		if e.Source == "" {
			e.Source = "scanner"
		}
		r.edges = append(r.edges, e)
	}
	return nil
}

func (r *MemComponentEdgeRepo) ListByProject(_ context.Context, projectUUID string) ([]domain.ComponentEdge, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []domain.ComponentEdge
	for _, e := range r.edges {
		if e.ProjectUUID == projectUUID {
			out = append(out, e)
		}
	}
	return out, nil
}

func (r *MemComponentEdgeRepo) ListParents(_ context.Context, projectUUID, childPurl string) ([]domain.ComponentEdge, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []domain.ComponentEdge
	for _, e := range r.edges {
		if e.ProjectUUID == projectUUID && e.ChildPurl == childPurl {
			out = append(out, e)
		}
	}
	return out, nil
}

func (r *MemComponentEdgeRepo) ListChildren(_ context.Context, projectUUID, parentPurl string) ([]domain.ComponentEdge, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []domain.ComponentEdge
	for _, e := range r.edges {
		if e.ProjectUUID == projectUUID && e.ParentPurl == parentPurl {
			out = append(out, e)
		}
	}
	return out, nil
}

func (r *MemComponentEdgeRepo) DeleteByBOM(_ context.Context, bomUUID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.edges[:0]
	for _, e := range r.edges {
		if e.BOMUUID != bomUUID {
			out = append(out, e)
		}
	}
	r.edges = out
	return nil
}

func (r *MemComponentEdgeRepo) DeleteByProject(_ context.Context, projectUUID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.edges[:0]
	for _, e := range r.edges {
		if e.ProjectUUID != projectUUID {
			out = append(out, e)
		}
	}
	r.edges = out
	return nil
}
