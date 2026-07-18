package repository

import (
	"context"
	"sort"
	"sync"
	"time"

	"sca-go/internal/domain"
)

type MemFindingRepo struct {
	mu              sync.RWMutex
	data            []domain.Finding
	activeBOMByProj map[string]string
}

func NewMemFindingRepo() *MemFindingRepo {
	return &MemFindingRepo{activeBOMByProj: map[string]string{}}
}

func (r *MemFindingRepo) SaveBatch(_ context.Context, fs []domain.Finding) error {
	if len(fs) == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.activeBOMByProj[fs[0].ProjectUUID] = fs[0].BOMUUID
	r.data = append(r.data, fs...)
	return nil
}

func (r *MemFindingRepo) ListByProject(_ context.Context, projectUUID string) ([]domain.Finding, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []domain.Finding
	for _, f := range r.data {
		if f.ProjectUUID == projectUUID {
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Vulnerability.Severity == out[j].Vulnerability.Severity {
			if out[i].Vulnerability.CVSS3 == out[j].Vulnerability.CVSS3 {
				return out[i].FoundAt.After(out[j].FoundAt)
			}
			return out[i].Vulnerability.CVSS3 > out[j].Vulnerability.CVSS3
		}
		return out[i].Vulnerability.Severity < out[j].Vulnerability.Severity
	})
	return out, nil
}

func (r *MemFindingRepo) DeleteByProject(_ context.Context, projectUUID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	filtered := make([]domain.Finding, 0, len(r.data))
	for _, f := range r.data {
		if f.ProjectUUID != projectUUID {
			filtered = append(filtered, f)
		}
	}
	r.data = filtered
	delete(r.activeBOMByProj, projectUUID)
	return nil
}

func (r *MemFindingRepo) DeleteByBOM(_ context.Context, bomUUID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	filtered := make([]domain.Finding, 0, len(r.data))
	projects := make(map[string]struct{})
	for _, f := range r.data {
		if f.BOMUUID != bomUUID {
			filtered = append(filtered, f)
			continue
		}
		projects[f.ProjectUUID] = struct{}{}
	}
	r.data = filtered
	for projectUUID := range projects {
		if r.activeBOMByProj[projectUUID] == bomUUID {
			delete(r.activeBOMByProj, projectUUID)
		}
	}
	return nil
}

func (r *MemFindingRepo) ListByBOM(_ context.Context, bomUUID string) ([]domain.Finding, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []domain.Finding
	for _, f := range r.data {
		if f.BOMUUID == bomUUID {
			out = append(out, f)
		}
	}
	return out, nil
}

func (r *MemFindingRepo) GetByUUID(_ context.Context, findingUUID string) (*domain.Finding, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for i := range r.data {
		if r.data[i].UUID == findingUUID {
			f := r.data[i]
			return &f, nil
		}
	}
	return nil, nil
}

func (r *MemFindingRepo) UpdateAnalysis(_ context.Context, findingUUID, state, comment, author string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UTC()
	for i, f := range r.data {
		if f.UUID == findingUUID {
			r.data[i].AnalysisState = state
			r.data[i].AnalysisComment = comment
			r.data[i].AnalysisBy = author
			r.data[i].AnalysisAt = &now
			r.data[i].Suppressed = state == "NOT_AFFECTED" || state == "FALSE_POSITIVE"
			return nil
		}
	}
	return nil
}
