package repository

import (
	"context"
	"sync"

	"sca-go/internal/domain"
)

type MemAnalysisAuditRepo struct {
	mu   sync.RWMutex
	data []domain.AnalysisAudit
}

func NewMemAnalysisAuditRepo() *MemAnalysisAuditRepo { return &MemAnalysisAuditRepo{} }

func (r *MemAnalysisAuditRepo) Append(_ context.Context, e domain.AnalysisAudit) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.data = append(r.data, e)
	return nil
}

func (r *MemAnalysisAuditRepo) ListByFinding(_ context.Context, findingUUID string) ([]domain.AnalysisAudit, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []domain.AnalysisAudit
	for _, e := range r.data {
		if e.FindingUUID == findingUUID {
			out = append(out, e)
		}
	}
	return out, nil
}
