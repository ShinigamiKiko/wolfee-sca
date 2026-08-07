package service

import (
	"context"
	"testing"
	"time"

	"sca-go/internal/domain"
)

func TestValidRescanInterval(t *testing.T) {
	for _, value := range []int{5, 12, 24, 120, 360, 720} {
		value := value
		t.Run("allowed", func(t *testing.T) {
			if !validRescanInterval(&value) {
				t.Fatalf("interval %d rejected", value)
			}
		})
	}
	for _, value := range []int{0, 1, 6, 48, 721} {
		value := value
		t.Run("rejected", func(t *testing.T) {
			if validRescanInterval(&value) {
				t.Fatalf("interval %d accepted", value)
			}
		})
	}
	if !validRescanInterval(nil) {
		t.Fatal("nil interval should disable scheduled rescans")
	}
}

func TestScheduleDueRescansQueuesDefaultBranchOnly(t *testing.T) {
	svc, stores, _ := governanceTestService(t)
	project, err := svc.CreateProject(context.Background(), domain.Project{Name: "scheduled-rescan"})
	if err != nil {
		t.Fatalf("create project: %v", err)
	}
	interval := 5
	project.RescanIntervalHours = &interval
	if err := stores.Projects.Update(context.Background(), project); err != nil {
		t.Fatalf("update project: %v", err)
	}
	defaultBranch, err := stores.Branches.GetDefault(context.Background(), project.UUID)
	if err != nil {
		t.Fatalf("get default branch: %v", err)
	}
	feature, err := svc.CreateBranch(context.Background(), project.UUID, "feature")
	if err != nil {
		t.Fatalf("create feature branch: %v", err)
	}
	now := time.Now().UTC()
	for _, bom := range []domain.BOM{
		{UUID: "default-bom", ProjectUUID: project.UUID, BranchUUID: defaultBranch.UUID, UploadedAt: now.Add(-6 * time.Hour), Status: domain.BOMStatusActive},
		{UUID: "feature-bom", ProjectUUID: project.UUID, BranchUUID: feature.UUID, UploadedAt: now.Add(-6 * time.Hour), Status: domain.BOMStatusActive},
	} {
		if err := stores.BOMs.Save(context.Background(), bom); err != nil {
			t.Fatalf("save BOM: %v", err)
		}
	}
	if err := stores.Jobs.Create(context.Background(), domain.Job{
		UUID: "default-done", ProjectUUID: project.UUID, BranchUUID: defaultBranch.UUID,
		BOMUUID: "default-bom", Status: domain.JobDone, CreatedAt: now.Add(-6 * time.Hour), UpdatedAt: now.Add(-6 * time.Hour),
	}); err != nil {
		t.Fatalf("save default job: %v", err)
	}
	if err := stores.Jobs.Create(context.Background(), domain.Job{
		UUID: "feature-done", ProjectUUID: project.UUID, BranchUUID: feature.UUID,
		BOMUUID: "feature-bom", Status: domain.JobDone, CreatedAt: now.Add(-6 * time.Hour), UpdatedAt: now.Add(-6 * time.Hour),
	}); err != nil {
		t.Fatalf("save feature job: %v", err)
	}

	queued, err := svc.ScheduleDueRescans(context.Background(), now)
	if err != nil {
		t.Fatalf("schedule rescans: %v", err)
	}
	if queued != 1 {
		t.Fatalf("queued %d rescans, want 1", queued)
	}
	defaultJobs, _ := stores.Jobs.ListByBranch(context.Background(), project.UUID, defaultBranch.UUID)
	featureJobs, _ := stores.Jobs.ListByBranch(context.Background(), project.UUID, feature.UUID)
	if len(defaultJobs) != 2 || len(featureJobs) != 1 {
		t.Fatalf("unexpected jobs: default=%d feature=%d", len(defaultJobs), len(featureJobs))
	}
}

func TestScheduleDueRescansDoesNotDuplicateActiveJob(t *testing.T) {
	svc, stores, _ := governanceTestService(t)
	project, err := svc.CreateProject(context.Background(), domain.Project{Name: "scheduled-rescan-duplicate"})
	if err != nil {
		t.Fatalf("create project: %v", err)
	}
	interval := 5
	project.RescanIntervalHours = &interval
	if err := stores.Projects.Update(context.Background(), project); err != nil {
		t.Fatalf("update project: %v", err)
	}
	branch, _ := stores.Branches.GetDefault(context.Background(), project.UUID)
	now := time.Now().UTC().Add(-6 * time.Hour)
	if err := stores.BOMs.Save(context.Background(), domain.BOM{UUID: "duplicate-bom", ProjectUUID: project.UUID, BranchUUID: branch.UUID, UploadedAt: now, Status: domain.BOMStatusActive}); err != nil {
		t.Fatalf("save BOM: %v", err)
	}
	if err := stores.Jobs.Create(context.Background(), domain.Job{UUID: "active-job", ProjectUUID: project.UUID, BranchUUID: branch.UUID, BOMUUID: "duplicate-bom", Status: domain.JobProcessing, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("save active job: %v", err)
	}

	queued, err := svc.ScheduleDueRescans(context.Background(), time.Now().UTC())
	if err != nil {
		t.Fatalf("schedule rescans: %v", err)
	}
	if queued != 1 {
		t.Fatalf("queued %d rescans, want existing job to be reused", queued)
	}
	jobs, _ := stores.Jobs.ListByBranch(context.Background(), project.UUID, branch.UUID)
	if len(jobs) != 1 {
		t.Fatalf("created duplicate job, got %d jobs", len(jobs))
	}
}
