package repository

import (
	"context"
	"sort"
	"sync"
	"time"

	"sca-go/internal/domain"
)

type MemAPIKeyRepo struct {
	mu     sync.RWMutex
	nextID int64
	byID   map[int64]domain.APIKey
}

func NewMemAPIKeyRepo() *MemAPIKeyRepo {
	return &MemAPIKeyRepo{byID: map[int64]domain.APIKey{}}
}

func (r *MemAPIKeyRepo) Create(_ context.Context, k domain.APIKey) (domain.APIKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nextID++
	k.ID = r.nextID
	if k.CreatedAt.IsZero() {
		k.CreatedAt = time.Now()
	}
	r.byID[k.ID] = k
	return k, nil
}

func (r *MemAPIKeyRepo) GetByHash(_ context.Context, hash string) (*domain.APIKey, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, k := range r.byID {
		if k.KeyHash == hash {
			cp := k
			return &cp, nil
		}
	}
	return nil, nil
}

func (r *MemAPIKeyRepo) List(_ context.Context) ([]domain.APIKey, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]domain.APIKey, 0, len(r.byID))
	for _, k := range r.byID {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (r *MemAPIKeyRepo) Delete(_ context.Context, id int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.byID, id)
	return nil
}

func (r *MemAPIKeyRepo) TouchLastUsed(_ context.Context, id int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if k, ok := r.byID[id]; ok {
		now := time.Now()
		k.LastUsed = &now
		r.byID[id] = k
	}
	return nil
}
