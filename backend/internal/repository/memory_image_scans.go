package repository

import (
	"context"
	"fmt"
	"sort"
	"sync"

	"sca-go/internal/domain"
)

type MemImageScanRepo struct {
	mu   sync.RWMutex
	data map[string]domain.ImageScan
}

func NewMemImageScanRepo() *MemImageScanRepo {
	return &MemImageScanRepo{data: map[string]domain.ImageScan{}}
}

func (r *MemImageScanRepo) Save(_ context.Context, s domain.ImageScan) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.data[s.UUID] = s
	return nil
}

func (r *MemImageScanRepo) GetByID(_ context.Context, uuid string) (*domain.ImageScan, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s, ok := r.data[uuid]
	if !ok {
		return nil, fmt.Errorf("image scan not found")
	}
	return &s, nil
}

func (r *MemImageScanRepo) ListByProject(_ context.Context, projectUUID string) ([]domain.ImageScan, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []domain.ImageScan
	for _, s := range r.data {
		if s.ProjectUUID != projectUUID {
			continue
		}
		clone := s
		clone.Vulnerabilities = nil
		out = append(out, clone)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UploadedAt.After(out[j].UploadedAt) })
	return out, nil
}

func (r *MemImageScanRepo) Delete(_ context.Context, uuid string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.data, uuid)
	return nil
}

func (r *MemImageScanRepo) ListByBranch(_ context.Context, projectUUID, branchUUID string) ([]domain.ImageScan, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []domain.ImageScan
	for _, scan := range r.data {
		if scan.ProjectUUID != projectUUID || (branchUUID != "" && scan.BranchUUID != branchUUID) {
			continue
		}
		clone := scan
		clone.Vulnerabilities = nil
		out = append(out, clone)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UploadedAt.After(out[j].UploadedAt) })
	return out, nil
}
