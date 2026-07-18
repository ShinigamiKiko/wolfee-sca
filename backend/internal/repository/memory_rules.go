package repository

import (
	"context"
	"fmt"
	"sync"

	"sca-go/internal/domain"
)

type MemRulesRepo struct {
	mu         sync.RWMutex
	cfg        domain.RulesConfig
	perProject map[string]domain.RulesConfig
}

func NewMemRulesRepo() *MemRulesRepo {
	return &MemRulesRepo{
		cfg:        domain.DefaultRulesConfig(),
		perProject: make(map[string]domain.RulesConfig),
	}
}

func (r *MemRulesRepo) Get(_ context.Context) (domain.RulesConfig, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cfg, nil
}

func (r *MemRulesRepo) Save(_ context.Context, cfg domain.RulesConfig) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cfg = cfg
	return nil
}

func (r *MemRulesRepo) GetForProject(_ context.Context, projectUUID string) (domain.RulesConfig, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if cfg, ok := r.perProject[projectUUID]; ok {
		return cfg, nil
	}
	return domain.RulesConfig{}, fmt.Errorf("no project-specific rules for %q", projectUUID)
}

func (r *MemRulesRepo) SaveForProject(_ context.Context, projectUUID string, cfg domain.RulesConfig) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.perProject[projectUUID] = cfg
	return nil
}
