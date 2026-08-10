package repository

import (
	"context"
	"time"

	"sca-go/internal/domain"
)

type ProjectRepository interface {
	Create(ctx context.Context, p domain.Project) error
	GetByID(ctx context.Context, uuid string) (*domain.Project, error)
	GetBySlug(ctx context.Context, slug string) (*domain.Project, error)
	List(ctx context.Context) ([]domain.Project, error)
	Exists(ctx context.Context, uuid string) (bool, error)
	ExistsByNameVersion(ctx context.Context, name, version string) (bool, error)
	ExistsBySlug(ctx context.Context, slug string) (bool, error)
	Update(ctx context.Context, p domain.Project) error
	Delete(ctx context.Context, uuid string) error
}

type ProjectBranchRepository interface {
	Create(ctx context.Context, branch domain.ProjectBranch) error
	GetByID(ctx context.Context, uuid string) (*domain.ProjectBranch, error)
	GetByName(ctx context.Context, projectUUID, name string) (*domain.ProjectBranch, error)
	GetDefault(ctx context.Context, projectUUID string) (*domain.ProjectBranch, error)
	ListByProject(ctx context.Context, projectUUID string) ([]domain.ProjectBranch, error)
	Touch(ctx context.Context, branchUUID string, at time.Time) error
	Delete(ctx context.Context, branchUUID string) error
	DeleteByProject(ctx context.Context, projectUUID string) error
}

type BOMRepository interface {
	Save(ctx context.Context, bom domain.BOM) error
	GetByID(ctx context.Context, uuid string) (*domain.BOM, error)
	GetActive(ctx context.Context, projectUUID string) (*domain.BOM, error)
	ListByProject(ctx context.Context, projectUUID string) ([]domain.BOM, error)
	SupersedeAll(ctx context.Context, projectUUID string) error
	SupersedeAllPartial(ctx context.Context, projectUUID string) error
	UpdateStatus(ctx context.Context, bomUUID string, status domain.BOMStatus) error
	UpdateSummary(ctx context.Context, bomUUID string, summary domain.ImportSummary) error
	PruneOldBOMs(ctx context.Context, projectUUID string, keep int) (int, error)
	Delete(ctx context.Context, bomUUID string) error
	DeleteByProject(ctx context.Context, projectUUID string) error
	GetActiveByBranch(ctx context.Context, projectUUID, branchUUID string) (*domain.BOM, error)
	ListByBranch(ctx context.Context, projectUUID, branchUUID string) ([]domain.BOM, error)
	SupersedeBranch(ctx context.Context, projectUUID, branchUUID string) error
	SupersedeBranchPartials(ctx context.Context, projectUUID, branchUUID string) error
	PruneOldBOMsByBranch(ctx context.Context, projectUUID, branchUUID string, keep int) (int, error)
}

type ComponentRepository interface {
	SaveBatch(ctx context.Context, components []domain.Component) error
	ListByProject(ctx context.Context, projectUUID string) ([]domain.Component, error)
	DeleteByBOM(ctx context.Context, bomUUID string) error
	DeleteByProject(ctx context.Context, projectUUID string) error
}

type ComponentEdgeRepository interface {
	SaveBatch(ctx context.Context, edges []domain.ComponentEdge) error
	ListByProject(ctx context.Context, projectUUID string) ([]domain.ComponentEdge, error)
	ListParents(ctx context.Context, projectUUID, childPurl string) ([]domain.ComponentEdge, error)
	ListChildren(ctx context.Context, projectUUID, parentPurl string) ([]domain.ComponentEdge, error)
	DeleteByBOM(ctx context.Context, bomUUID string) error
	DeleteByProject(ctx context.Context, projectUUID string) error
}

type FindingRepository interface {
	SaveBatch(ctx context.Context, findings []domain.Finding) error
	ListByProject(ctx context.Context, projectUUID string) ([]domain.Finding, error)
	ListByBOM(ctx context.Context, bomUUID string) ([]domain.Finding, error)
	GetByUUID(ctx context.Context, findingUUID string) (*domain.Finding, error)
	UpdateAnalysis(ctx context.Context, findingUUID string, state, comment, author string) error
	DeleteByBOM(ctx context.Context, bomUUID string) error
	DeleteByProject(ctx context.Context, projectUUID string) error
}

type AnalysisAuditRepository interface {
	Append(ctx context.Context, entry domain.AnalysisAudit) error
	ListByFinding(ctx context.Context, findingUUID string) ([]domain.AnalysisAudit, error)
}

type JobRepository interface {
	Create(ctx context.Context, job domain.Job) error
	GetByID(ctx context.Context, uuid string) (*domain.Job, error)
	ClaimNext(ctx context.Context) (*domain.Job, error)
	UpdateStatus(ctx context.Context, uuid string, status domain.JobStatus, errMsg string) error
	ListByProject(ctx context.Context, projectUUID string) ([]domain.Job, error)
	ListByBranch(ctx context.Context, projectUUID, branchUUID string) ([]domain.Job, error)
	ResetStuckJobs(ctx context.Context) (int, error)
	ReclaimStuckJobs(ctx context.Context, olderThan time.Duration) (int, error)
}

type RulesRepository interface {
	Get(ctx context.Context) (domain.RulesConfig, error)
	Save(ctx context.Context, cfg domain.RulesConfig) error
	GetForProject(ctx context.Context, projectUUID string) (domain.RulesConfig, error)
	SaveForProject(ctx context.Context, projectUUID string, cfg domain.RulesConfig) error
}

// PortfolioGateRepository computes every project's verdict in one query. It is
// optional: without it the service falls back to evaluating projects one by one,
// which returns the same numbers at a higher cost.
type PortfolioGateRepository interface {
	PortfolioGate(ctx context.Context) ([]domain.PortfolioQualityGateProject, error)
}

type ImageScanRepository interface {
	Save(ctx context.Context, scan domain.ImageScan) error
	GetByID(ctx context.Context, uuid string) (*domain.ImageScan, error)
	ListByProject(ctx context.Context, projectUUID string) ([]domain.ImageScan, error)
	ListByBranch(ctx context.Context, projectUUID, branchUUID string) ([]domain.ImageScan, error)
	Delete(ctx context.Context, uuid string) error
}

type UserRepository interface {
	Create(ctx context.Context, u domain.User) (domain.User, error)
	GetByID(ctx context.Context, id int64) (*domain.User, error)
	GetByUsername(ctx context.Context, username string) (*domain.User, error)
	List(ctx context.Context) ([]domain.User, error)
	Update(ctx context.Context, u domain.User) error
	UpdatePassword(ctx context.Context, id int64, hash string, forceChange bool) error
	UpdateLastLogin(ctx context.Context, id int64) error
	Delete(ctx context.Context, id int64) error
	Count(ctx context.Context) (int, error)
	SetPermissions(ctx context.Context, userID int64, perms []string) error
	ListPermissions(ctx context.Context, userID int64) ([]string, error)
	EffectivePermissions(ctx context.Context, userID int64) (perms []string, teamIDs []int64, err error)
	CountWithPermission(ctx context.Context, perm string) (int, error)
}

type TeamRepository interface {
	Create(ctx context.Context, t domain.Team) (domain.Team, error)
	GetByID(ctx context.Context, id int64) (*domain.Team, error)
	GetByName(ctx context.Context, name string) (*domain.Team, error)
	List(ctx context.Context) ([]domain.Team, error)
	Update(ctx context.Context, t domain.Team) error
	Delete(ctx context.Context, id int64) error
	AddMember(ctx context.Context, teamID, userID int64) error
	RemoveMember(ctx context.Context, teamID, userID int64) error
	ListMembers(ctx context.Context, teamID int64) ([]domain.User, error)
	ListTeamsForUser(ctx context.Context, userID int64) ([]domain.Team, error)
	SetPermissions(ctx context.Context, teamID int64, perms []string) error
	ListPermissions(ctx context.Context, teamID int64) ([]string, error)
}

type APIKeyRepository interface {
	Create(ctx context.Context, k domain.APIKey) (domain.APIKey, error)
	GetByHash(ctx context.Context, hash string) (*domain.APIKey, error)
	List(ctx context.Context) ([]domain.APIKey, error)
	Delete(ctx context.Context, id int64) error
	TouchLastUsed(ctx context.Context, id int64) error
}

type ACLRepository interface {
	TeamsForProject(ctx context.Context, projectUUID string) ([]int64, error)
	ProjectUUIDsForTeams(ctx context.Context, teamIDs []int64) (map[string]bool, error)
	HasAccess(ctx context.Context, projectUUID string, teamIDs []int64) (bool, error)
	SetProjectTeams(ctx context.Context, projectUUID string, teamIDs []int64) error
	GrantAccess(ctx context.Context, projectUUID string, teamID int64) error
	ProjectGrants(ctx context.Context, projectUUID string) ([]domain.ProjectTeamGrant, error)
	HasProjectPermission(ctx context.Context, projectUUID string, teamIDs []int64, permission domain.ProjectPermission) (bool, error)
	SetProjectGrants(ctx context.Context, projectUUID string, grants []domain.ProjectTeamGrant) error
	GrantAllProjectPermissions(ctx context.Context, projectUUID string, teamID int64) error
}

type SecretsRepository interface {
	Get(ctx context.Context, key string) (string, error)
	Set(ctx context.Context, key, value string) error
}
