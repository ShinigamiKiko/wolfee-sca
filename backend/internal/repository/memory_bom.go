package repository

import (
	"context"
	"fmt"
	"sort"
	"sync"

	"sca-go/internal/domain"
)

type MemBOMRepo struct {
	mu   sync.RWMutex
	byID map[string]domain.BOM
}

func NewMemBOMRepo() *MemBOMRepo {
	return &MemBOMRepo{byID: map[string]domain.BOM{}}
}

func (r *MemBOMRepo) Save(_ context.Context, b domain.BOM) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.byID[b.UUID] = b
	return nil
}

func (r *MemBOMRepo) GetByID(_ context.Context, uuid string) (*domain.BOM, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	b, ok := r.byID[uuid]
	if !ok {
		return nil, fmt.Errorf("bom %q not found", uuid)
	}
	return &b, nil
}

func (r *MemBOMRepo) ListByProject(_ context.Context, projectUUID string) ([]domain.BOM, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []domain.BOM
	for _, b := range r.byID {
		if b.ProjectUUID == projectUUID {
			out = append(out, b)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UploadedAt.After(out[j].UploadedAt) })
	return out, nil
}

func (r *MemBOMRepo) GetActive(_ context.Context, projectUUID string) (*domain.BOM, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var latestActive *domain.BOM
	var latestPartial *domain.BOM
	for _, b := range r.byID {
		bb := b
		if b.ProjectUUID != projectUUID {
			continue
		}
		if b.Status == domain.BOMStatusActive {
			if latestActive == nil || b.UploadedAt.After(latestActive.UploadedAt) {
				latestActive = &bb
			}
		}
		if b.Status == domain.BOMStatusPartial {
			if latestPartial == nil || b.UploadedAt.After(latestPartial.UploadedAt) {
				latestPartial = &bb
			}
		}
	}
	if latestActive != nil {
		return latestActive, nil
	}
	if latestPartial == nil {
		return nil, fmt.Errorf("no active BOM for project %q", projectUUID)
	}
	return latestPartial, nil
}

func (r *MemBOMRepo) SupersedeAll(_ context.Context, projectUUID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, b := range r.byID {
		isActive := b.Status == domain.BOMStatusActive || b.Status == domain.BOMStatusPartial
		if b.ProjectUUID == projectUUID && isActive {
			b.Status = domain.BOMStatusSuperseded
			r.byID[id] = b
		}
	}
	return nil
}

func (r *MemBOMRepo) SupersedeAllPartial(_ context.Context, projectUUID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, b := range r.byID {
		if b.ProjectUUID == projectUUID && b.Status == domain.BOMStatusPartial {
			b.Status = domain.BOMStatusSuperseded
			r.byID[id] = b
		}
	}
	return nil
}

func (r *MemBOMRepo) UpdateStatus(_ context.Context, bomUUID string, status domain.BOMStatus) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.byID[bomUUID]
	if !ok {
		return fmt.Errorf("bom %q not found", bomUUID)
	}
	b.Status = status
	r.byID[bomUUID] = b
	return nil
}

func (r *MemBOMRepo) UpdateSummary(_ context.Context, bomUUID string, summary domain.ImportSummary) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.byID[bomUUID]
	if !ok {
		return nil
	}
	b.Summary = &summary
	r.byID[bomUUID] = b
	return nil
}

func (r *MemBOMRepo) PruneOldBOMs(_ context.Context, projectUUID string, keep int) (int, error) {
	if keep < 1 {
		keep = 1
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	var boms []domain.BOM
	for _, b := range r.byID {
		if b.ProjectUUID == projectUUID {
			boms = append(boms, b)
		}
	}
	sort.Slice(boms, func(i, j int) bool {
		return boms[i].UploadedAt.After(boms[j].UploadedAt)
	})

	pruned := 0
	for i, b := range boms {
		if i < keep {
			continue
		}
		if b.Status == domain.BOMStatusActive || b.Status == domain.BOMStatusPartial {
			continue
		}
		delete(r.byID, b.UUID)
		pruned++
	}
	return pruned, nil
}

func (r *MemBOMRepo) Delete(_ context.Context, bomUUID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.byID, bomUUID)
	return nil
}

func (r *MemBOMRepo) DeleteByProject(_ context.Context, projectUUID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, b := range r.byID {
		if b.ProjectUUID == projectUUID {
			delete(r.byID, id)
		}
	}
	return nil
}

func (r *MemBOMRepo) ListByBranch(_ context.Context, projectUUID, branchUUID string) ([]domain.BOM, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]domain.BOM, 0)
	for _, b := range r.byID {
		if b.ProjectUUID == projectUUID && (branchUUID == "" || b.BranchUUID == branchUUID) {
			out = append(out, b)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UploadedAt.After(out[j].UploadedAt) })
	return out, nil
}

func (r *MemBOMRepo) GetActiveByBranch(_ context.Context, projectUUID, branchUUID string) (*domain.BOM, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	// The newest report wins regardless of status: a partial scan that ran
	// after a complete one is still the latest known state of the branch, and
	// hiding it behind the older ACTIVE row silently showed stale results.
	var newest *domain.BOM
	for _, b := range r.byID {
		if b.ProjectUUID != projectUUID || (branchUUID != "" && b.BranchUUID != branchUUID) {
			continue
		}
		if b.Status != domain.BOMStatusActive && b.Status != domain.BOMStatusPartial {
			continue
		}
		bb := b
		switch {
		case newest == nil:
			newest = &bb
		case bb.UploadedAt.After(newest.UploadedAt):
			newest = &bb
		case bb.UploadedAt.Equal(newest.UploadedAt) && bb.Status == domain.BOMStatusActive:
			newest = &bb
		}
	}
	active, partial := newest, newest
	if active != nil {
		return active, nil
	}
	if partial != nil {
		return partial, nil
	}
	return nil, fmt.Errorf("no active BOM for branch %q", branchUUID)
}

func (r *MemBOMRepo) SupersedeBranch(_ context.Context, projectUUID, branchUUID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, b := range r.byID {
		if b.ProjectUUID == projectUUID && (branchUUID == "" || b.BranchUUID == branchUUID) &&
			(b.Status == domain.BOMStatusActive || b.Status == domain.BOMStatusPartial) {
			b.Status = domain.BOMStatusSuperseded
			r.byID[id] = b
		}
	}
	return nil
}

func (r *MemBOMRepo) SupersedeBranchPartials(_ context.Context, projectUUID, branchUUID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, b := range r.byID {
		if b.ProjectUUID == projectUUID && (branchUUID == "" || b.BranchUUID == branchUUID) && b.Status == domain.BOMStatusPartial {
			b.Status = domain.BOMStatusSuperseded
			r.byID[id] = b
		}
	}
	return nil
}

func (r *MemBOMRepo) PruneOldBOMsByBranch(_ context.Context, projectUUID, branchUUID string, keep int) (int, error) {
	if keep < 1 {
		keep = 1
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	boms := make([]domain.BOM, 0)
	for _, b := range r.byID {
		if b.ProjectUUID == projectUUID && (branchUUID == "" || b.BranchUUID == branchUUID) {
			boms = append(boms, b)
		}
	}
	sort.Slice(boms, func(i, j int) bool { return boms[i].UploadedAt.After(boms[j].UploadedAt) })
	pruned := 0
	for i, b := range boms {
		if i < keep || b.Status == domain.BOMStatusActive || b.Status == domain.BOMStatusPartial {
			continue
		}
		delete(r.byID, b.UUID)
		pruned++
	}
	return pruned, nil
}
