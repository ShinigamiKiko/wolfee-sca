package repository

import (
	"context"
	"fmt"
	"sync"
	"time"

	"sca-go/internal/domain"
)

type MemJobRepo struct {
	mu   sync.Mutex
	byID map[string]domain.Job
	q    []string
}

func NewMemJobRepo() *MemJobRepo {
	return &MemJobRepo{byID: map[string]domain.Job{}}
}

func (r *MemJobRepo) Create(_ context.Context, j domain.Job) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.byID[j.UUID] = j
	if j.Status == domain.JobPending {
		r.q = append(r.q, j.UUID)
	}
	return nil
}

func (r *MemJobRepo) GetByID(_ context.Context, uuid string) (*domain.Job, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	j, ok := r.byID[uuid]
	if !ok {
		return nil, fmt.Errorf("job %q not found", uuid)
	}
	return &j, nil
}

func (r *MemJobRepo) ClaimNext(_ context.Context) (*domain.Job, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for len(r.q) > 0 {
		id := r.q[0]
		r.q = r.q[1:]
		j, ok := r.byID[id]
		if !ok || j.Status != domain.JobPending {
			continue
		}
		j.Status = domain.JobProcessing
		j.UpdatedAt = time.Now().UTC()
		r.byID[id] = j
		return &j, nil
	}
	return nil, nil
}

func (r *MemJobRepo) ResetStuckJobs(_ context.Context) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for id, j := range r.byID {
		if j.Status == domain.JobProcessing {
			j.Status = domain.JobPending
			j.UpdatedAt = time.Now().UTC()
			r.byID[id] = j
			r.q = append(r.q, id)
			n++
		}
	}
	return n, nil
}

func (r *MemJobRepo) ReclaimStuckJobs(_ context.Context, olderThan time.Duration) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cutoff := time.Now().Add(-olderThan)
	n := 0
	for id, j := range r.byID {
		if j.Status == domain.JobProcessing && j.UpdatedAt.Before(cutoff) {
			j.Status = domain.JobPending
			j.UpdatedAt = time.Now().UTC()
			r.byID[id] = j
			r.q = append(r.q, id)
			n++
		}
	}
	return n, nil
}

func (r *MemJobRepo) UpdateStatus(_ context.Context, uuid string, status domain.JobStatus, errMsg string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	j, ok := r.byID[uuid]
	if !ok {
		return fmt.Errorf("job %q not found", uuid)
	}
	j.Status = status
	j.Error = errMsg
	j.UpdatedAt = time.Now().UTC()
	r.byID[uuid] = j
	return nil
}

func (r *MemJobRepo) ListByProject(_ context.Context, projectUUID string) ([]domain.Job, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []domain.Job
	for _, j := range r.byID {
		if j.ProjectUUID == projectUUID {
			out = append(out, j)
		}
	}
	return out, nil
}

func (r *MemJobRepo) ListByBranch(_ context.Context, projectUUID, branchUUID string) ([]domain.Job, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []domain.Job
	for _, j := range r.byID {
		if j.ProjectUUID == projectUUID && (branchUUID == "" || j.BranchUUID == branchUUID) {
			out = append(out, j)
		}
	}
	return out, nil
}
