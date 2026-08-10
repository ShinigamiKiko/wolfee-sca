package httphandler

import (
	"net/http"

	"sca-go/internal/auth"
	"sca-go/internal/service"
)

type Handler struct {
	svc         *service.Service
	authEnabled bool
	readyFn     func() bool
}

func New(svc *service.Service) *Handler { return &Handler{svc: svc} }

func NewWithAuthenticator(svc *service.Service) *Handler {
	return &Handler{svc: svc, authEnabled: true}
}

func (h *Handler) SetReadyFunc(fn func() bool) { h.readyFn = fn }

func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	r := func(pattern string, perm auth.Permission, fn http.HandlerFunc) {
		mux.HandleFunc(pattern, h.auth(perm, fn))
	}

	loginRL := newRateLimiterFromEnv("WOLFEE_LOGIN_RATE_PER_MIN", 20)
	bomRL := newRateLimiterFromEnv("WOLFEE_BOM_RATE_PER_MIN", 120)

	r("/api/v1/project", auth.ViewPortfolio, h.handleProjects)
	r("/api/v1/project/", "", h.handleProjectByID)
	r("/api/v1/project/lookup", auth.BOMUpload, h.handleProjectLookup)
	r("/api/v1/project-governance/", auth.ViewPortfolio, h.handleProjectGovernance)
	r("/api/v1/project-branch/", auth.ViewPortfolio, h.handleProjectBranchDelete)

	mux.HandleFunc("/api/v1/bom", bomRL.wrap(h.auth(auth.BOMUpload, h.handleBOMUpload)))
	r("/api/v1/bom/token/", auth.ViewPortfolio, h.handleBOMToken)
	r("/api/v1/bom/id/", auth.ViewPortfolio, h.handleBOMByID)
	r("/api/v1/bom/project/", auth.ViewPortfolio, h.handleBOMByProject)
	r("/api/v1/bom/rescan/", auth.BOMUpload, h.handleBOMRescan)
	r("/api/v1/scan/project/", auth.ViewPortfolio, h.handleScanHistoryByProject)

	r("/api/v1/component/project/", auth.ViewPortfolio, h.handleComponentsByProject)
	r("/api/v1/component/bom/", auth.ViewPortfolio, h.handleComponentsByBOM)
	r("/api/v1/component/edges/", auth.ViewPortfolio, h.handleComponentEdges)
	r("/api/v1/component/", auth.ViewPortfolio, h.handleComponentByID)

	r("/api/v1/finding/project/", auth.ViewVulnerability, h.handleFindingsByProject)
	r("/api/v1/finding/bom/", auth.ViewVulnerability, h.handleFindingsByBOM)
	r("/api/v1/finding/", auth.ViewVulnerability, h.handleFindingByID)

	r("/api/v1/triage/", auth.ViewVulnerability, h.handleTriage)

	r("/api/v1/vulnerability/project/", auth.ViewVulnerability, h.handleVulnsByProject)
	r("/api/v1/vulnerability/", auth.ViewVulnerability, h.handleVulnByID)
	r("/api/v1/quality-gate", auth.ViewVulnerability, h.handlePortfolioQualityGate)
	r("/api/v1/quality-gate/project/", auth.ViewVulnerability, h.handleBranchQualityGate)

	r("/api/v1/metrics/project/", auth.ViewPortfolio, h.handleProjectMetrics)

	r("/api/rules", auth.ViewPortfolio, h.handleRules)
	r("/api/v1/project-rules/", auth.ViewPortfolio, h.handleProjectRules)

	r("/api/v1/bom/summary/", auth.ViewPortfolio, h.handleImportSummary)

	r("/api/v1/image-scan/project/", auth.ViewPortfolio, h.handleImageScansByProject)
	r("/api/v1/image-scan/", auth.ViewPortfolio, h.handleImageScanByID)

	r("/api/v1/cve/", auth.ViewVulnerability, h.handleCVEByID)
	r("/api/v1/cve-batch", auth.ViewVulnerability, h.handleCVEBatch)

	mux.HandleFunc("/api/v1/auth/login", loginRL.wrap(h.handleLogin))
	r("/api/v1/auth/change-password", "", h.handleChangePassword)
	r("/api/v1/auth/me", "", h.handleMe)
	r("/api/v1/auth/logout", "", h.handleLogout)

	r("/api/v1/admin/users", auth.AccessManagement, h.handleAdminUsers)
	r("/api/v1/admin/users/", auth.AccessManagement, h.handleAdminUserByID)
	r("/api/v1/admin/teams", auth.AccessManagement, h.handleAdminTeams)
	r("/api/v1/admin/teams/", auth.AccessManagement, h.handleAdminTeamByID)
	r("/api/v1/admin/api-keys", auth.AccessManagement, h.handleAdminAPIKeys)
	r("/api/v1/admin/api-keys/", auth.AccessManagement, h.handleAdminAPIKeyByID)
	r("/api/v1/admin/permissions", auth.AccessManagement, h.handleAdminPermissions)
	r("/api/v1/admin/acl", auth.AccessManagement, h.handleAdminACL)
	r("/api/v1/admin/acl/project/", auth.AccessManagement, h.handleAdminACLByProject)

	mux.HandleFunc("/health", h.handleHealth)
	mux.HandleFunc("/health/live", h.handleHealthLive)
	mux.HandleFunc("/health/ready", h.handleHealthReady)

	mux.HandleFunc("/metrics", h.auth(auth.SystemConfiguration, h.handleMetrics))
}
