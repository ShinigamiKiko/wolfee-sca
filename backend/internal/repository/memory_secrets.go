package repository

import (
	"context"
	"sync"
)

type MemSecretsRepo struct {
	mu   sync.RWMutex
	vals map[string]string
}

func NewMemSecretsRepo() *MemSecretsRepo {
	return &MemSecretsRepo{vals: map[string]string{}}
}

func (r *MemSecretsRepo) Get(_ context.Context, key string) (string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.vals[key], nil
}

func (r *MemSecretsRepo) Set(_ context.Context, key, value string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.vals[key] = value
	return nil
}
