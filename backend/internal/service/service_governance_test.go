package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"sca-go/internal/auth"
	"sca-go/internal/domain"
	"sca-go/internal/repository"
)

func governanceTestService(t *testing.T) (*Service, Stores, int64) {
	t.Helper()
	users, teams := repository.NewMemAuthStores()
	stores := Stores{
		Projects: repository.NewMemProjectRepo(), Branches: repository.NewMemProjectBranchRepo(),
		BOMs: repository.NewMemBOMRepo(), Components: repository.NewMemComponentRepo(),
		Edges: repository.NewMemComponentEdgeRepo(), Findings: repository.NewMemFindingRepo(),
		AnalysisAudit: repository.NewMemAnalysisAuditRepo(), Jobs: repository.NewMemJobRepo(),
		Rules: repository.NewMemRulesRepo(), ImageScans: repository.NewMemImageScanRepo(),
		Users: users, Teams: teams, APIKeys: repository.NewMemAPIKeyRepo(),
		ACL: repository.NewMemACLRepo(), Secrets: repository.NewMemSecretsRepo(),
	}
	team, err := stores.Teams.Create(context.Background(), domain.Team{Name: "developers"})
	if err != nil {
		t.Fatalf("create team: %v", err)
	}
	return New(stores, branchNoopScanner{}, passRules{}), stores, team.ID
}

func projectPrincipal(teamID int64) context.Context {
	return auth.WithPrincipal(context.Background(), &auth.Principal{
		UserID: 42, Username: "project-user", TeamIDs: []int64{teamID},
		Permissions: map[auth.Permission]bool{
			auth.ViewPortfolio: true, auth.BOMUpload: true,
			auth.VulnerabilityAnalysis: true, auth.PolicyManagement: true,
		},
	})
}

func TestProjectPermissionRestrictsScan(t *testing.T) {
	svc, stores, teamID := governanceTestService(t)
	project, err := svc.CreateProject(context.Background(), domain.Project{Name: "permission-scope"})
	if err != nil {
		t.Fatalf("create project: %v", err)
	}
	if err := stores.ACL.SetProjectGrants(context.Background(), project.UUID, []domain.ProjectTeamGrant{{
		TeamID: teamID, Permissions: []domain.ProjectPermission{domain.ProjectBrowse},
	}}); err != nil {
		t.Fatalf("set grants: %v", err)
	}

	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`)
	_, err = svc.UploadBOM(projectPrincipal(teamID), project.UUID, raw)
	var appErr AppError
	if !errors.As(err, &appErr) || appErr.Code != 403 {
		t.Fatalf("scan without SCAN: expected 403, got %v", err)
	}

	if err := stores.ACL.SetProjectGrants(context.Background(), project.UUID, []domain.ProjectTeamGrant{{
		TeamID: teamID, Permissions: []domain.ProjectPermission{domain.ProjectBrowse, domain.ProjectScan},
	}}); err != nil {
		t.Fatalf("set scan grant: %v", err)
	}
	if _, err := svc.UploadBOM(projectPrincipal(teamID), project.UUID, raw); err != nil {
		t.Fatalf("scan with SCAN: %v", err)
	}
}

func TestInactiveBranchCleanupProtectsDefaultAndBusyBranches(t *testing.T) {
	svc, stores, _ := governanceTestService(t)
	project, err := svc.CreateProject(context.Background(), domain.Project{Name: "retention-scope"})
	if err != nil {
		t.Fatalf("create project: %v", err)
	}
	days := 1
	project.BranchRetentionDays = &days
	if err := stores.Projects.Update(context.Background(), project); err != nil {
		t.Fatalf("set retention: %v", err)
	}

	old, err := svc.CreateBranch(context.Background(), project.UUID, "old-merged")
	if err != nil {
		t.Fatalf("create old branch: %v", err)
	}
	busy, err := svc.CreateBranch(context.Background(), project.UUID, "still-scanning")
	if err != nil {
		t.Fatalf("create busy branch: %v", err)
	}
	oldAt := time.Now().UTC().Add(-48 * time.Hour)
	_ = stores.Branches.Touch(context.Background(), old.UUID, oldAt)
	_ = stores.Branches.Touch(context.Background(), busy.UUID, oldAt)
	if err := stores.Jobs.Create(context.Background(), domain.Job{
		UUID: "busy-job", ProjectUUID: project.UUID, BranchUUID: busy.UUID,
		BOMUUID: "busy-bom", Status: domain.JobProcessing, CreatedAt: oldAt, UpdatedAt: oldAt,
	}); err != nil {
		t.Fatalf("create busy job: %v", err)
	}

	deleted, err := svc.PruneInactiveBranches(context.Background(), time.Now().UTC())
	if err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if len(deleted) != 1 || deleted[0].UUID != old.UUID {
		t.Fatalf("unexpected deleted branches: %+v", deleted)
	}
	if _, err := stores.Branches.GetByID(context.Background(), busy.UUID); err != nil {
		t.Fatalf("busy branch deleted: %v", err)
	}
	def, err := stores.Branches.GetDefault(context.Background(), project.UUID)
	if err != nil || def == nil {
		t.Fatalf("default branch deleted: %v", err)
	}
}

func governanceAdminPrincipal(teamID int64) context.Context {
	permissions := map[auth.Permission]bool{}
	for _, permission := range auth.AllPermissions() {
		permissions[permission] = true
	}
	return auth.WithPrincipal(context.Background(), &auth.Principal{
		UserID: 7, Username: "security-admin", TeamIDs: []int64{teamID}, Permissions: permissions,
	})
}

func TestProjectGovernanceEnforcesTeamCapabilityCeiling(t *testing.T) {
	svc, stores, teamID := governanceTestService(t)
	project, err := svc.CreateProject(context.Background(), domain.Project{Name: "ceiling-scope"})
	if err != nil {
		t.Fatalf("create project: %v", err)
	}
	if err := stores.Teams.SetPermissions(context.Background(), teamID, []string{string(auth.ViewPortfolio)}); err != nil {
		t.Fatalf("set permissions: %v", err)
	}
	_, err = svc.UpdateProjectGovernance(governanceAdminPrincipal(teamID), project.UUID, nil, nil, []domain.ProjectTeamGrant{{
		TeamID: teamID, Permissions: []domain.ProjectPermission{domain.ProjectBrowse, domain.ProjectScan},
	}})
	var appErr AppError
	if !errors.As(err, &appErr) || appErr.Code != 400 {
		t.Fatalf("grant above ceiling: expected 400, got %v", err)
	}
	if err := stores.Teams.SetPermissions(context.Background(), teamID, []string{string(auth.ViewPortfolio), string(auth.BOMUpload)}); err != nil {
		t.Fatalf("expand permissions: %v", err)
	}
	out, err := svc.UpdateProjectGovernance(governanceAdminPrincipal(teamID), project.UUID, nil, nil, []domain.ProjectTeamGrant{{
		TeamID: teamID, Permissions: []domain.ProjectPermission{domain.ProjectBrowse, domain.ProjectScan},
	}})
	if err != nil {
		t.Fatalf("grant within ceiling: %v", err)
	}
	if len(out.Teams) != 1 || !containsProjectPermission(out.Teams[0].ProjectPermissionCeiling, domain.ProjectScan) {
		t.Fatalf("unexpected project ceiling: %+v", out.Teams)
	}
}

func TestProjectGovernanceReportsBranchImpactAndAudit(t *testing.T) {
	svc, stores, teamID := governanceTestService(t)
	globalPermissions := make([]string, 0, len(auth.AllPermissions()))
	for _, permission := range auth.AllPermissions() {
		globalPermissions = append(globalPermissions, string(permission))
	}
	if err := stores.Teams.SetPermissions(context.Background(), teamID, globalPermissions); err != nil {
		t.Fatalf("set permissions: %v", err)
	}
	project, err := svc.CreateProject(context.Background(), domain.Project{Name: "impact-scope"})
	if err != nil {
		t.Fatalf("create project: %v", err)
	}
	branch, err := svc.CreateBranch(context.Background(), project.UUID, "MR-42")
	if err != nil {
		t.Fatalf("create branch: %v", err)
	}
	now := time.Now().UTC()
	summary := &domain.ImportSummary{FindingsTotal: 3}
	if err := stores.BOMs.Save(context.Background(), domain.BOM{
		UUID: "impact-bom", ProjectUUID: project.UUID, BranchUUID: branch.UUID,
		UploadedAt: now, Status: domain.BOMStatusActive, Summary: summary,
	}); err != nil {
		t.Fatalf("save bom: %v", err)
	}
	if err := stores.Jobs.Create(context.Background(), domain.Job{
		UUID: "impact-job", ProjectUUID: project.UUID, BranchUUID: branch.UUID,
		BOMUUID: "impact-bom", Status: domain.JobDone, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("save job: %v", err)
	}
	days := 5
	out, err := svc.UpdateProjectGovernance(governanceAdminPrincipal(teamID), project.UUID, &days, nil, []domain.ProjectTeamGrant{{
		TeamID: teamID, Permissions: domain.AllProjectPermissions(),
	}})
	if err != nil {
		t.Fatalf("update governance: %v", err)
	}
	if out.Revision != 1 || out.UpdatedBy != "security-admin" || out.UpdatedAt == nil {
		t.Fatalf("unexpected audit metadata: revision=%d by=%q at=%v", out.Revision, out.UpdatedBy, out.UpdatedAt)
	}
	var impact *BranchGovernance
	for i := range out.Branches {
		if out.Branches[i].UUID == branch.UUID {
			impact = &out.Branches[i]
			break
		}
	}
	if impact == nil {
		t.Fatal("branch impact missing")
	}
	if impact.BOMCount != 1 || impact.FindingCount != 3 || impact.LastScanAt == nil || !impact.CanDelete {
		t.Fatalf("unexpected branch impact: %+v", impact)
	}
}

func TestProjectPermissionRequiresPrincipalGlobalCapability(t *testing.T) {
	svc, stores, teamID := governanceTestService(t)
	project, err := svc.CreateProject(context.Background(), domain.Project{Name: "principal-ceiling"})
	if err != nil {
		t.Fatalf("create project: %v", err)
	}
	branch, err := svc.CreateBranch(context.Background(), project.UUID, "feature")
	if err != nil {
		t.Fatalf("create branch: %v", err)
	}
	if err := stores.ACL.SetProjectGrants(context.Background(), project.UUID, []domain.ProjectTeamGrant{{
		TeamID: teamID, Permissions: []domain.ProjectPermission{domain.ProjectManageBranches},
	}}); err != nil {
		t.Fatalf("grant branch permission: %v", err)
	}
	ctx := auth.WithPrincipal(context.Background(), &auth.Principal{
		UserID: 9, Username: "limited", TeamIDs: []int64{teamID},
		Permissions: map[auth.Permission]bool{auth.ViewPortfolio: true, auth.PortfolioManagement: true},
	})
	err = svc.DeleteBranch(ctx, project.UUID, branch.Name)
	var appErr AppError
	if !errors.As(err, &appErr) || appErr.Code != 403 {
		t.Fatalf("missing BOM_UPLOAD: expected 403, got %v", err)
	}
}
