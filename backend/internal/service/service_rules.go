package service

import (
	"context"
	"strings"

	"sca-go/internal/domain"
)

func (s *Service) GetRules(ctx context.Context) (domain.RulesConfig, error) {
	return s.stores.Rules.Get(ctx)
}

func (s *Service) SaveRules(ctx context.Context, cfg domain.RulesConfig) error {
	return s.stores.Rules.Save(ctx, cfg)
}

func (s *Service) GetImportSummary(ctx context.Context, projectUUID string) (*domain.ImportSummary, error) {
	return s.GetImportSummaryForBranch(ctx, projectUUID, "")
}

func (s *Service) GetImportSummaryForBranch(ctx context.Context, projectUUID, branchRef string) (*domain.ImportSummary, error) {
	branch, err := s.ResolveBranch(ctx, projectUUID, branchRef)
	if err != nil {
		return nil, err
	}
	bom, err := s.stores.BOMs.GetActiveByBranch(ctx, projectUUID, branch.UUID)
	if err != nil {
		return nil, ErrNotFound("no active BOM for this project")
	}
	return bom.Summary, nil
}

func (s *Service) GetProjectRules(ctx context.Context, projectUUID string) (domain.RulesConfig, error) {
	if err := s.checkProjectAccess(ctx, projectUUID); err != nil {
		return domain.RulesConfig{}, err
	}
	return s.stores.Rules.GetForProject(ctx, projectUUID)
}

func (s *Service) SaveProjectRules(ctx context.Context, projectUUID string, cfg domain.RulesConfig) error {
	if err := s.checkProjectPermission(ctx, projectUUID, domain.ProjectManagePolicy); err != nil {
		return err
	}
	return s.stores.Rules.SaveForProject(ctx, projectUUID, cfg)
}

type TriageRequest struct {
	VulnID  string  `json:"vulnId"`
	Pkg     string  `json:"pkg"`
	Ver     string  `json:"ver"`
	Note    string  `json:"note"`
	Action  string  `json:"action"`
	Expires *string `json:"expires"`
	Author  string  `json:"author"`
}

func triageKey(vulnID, pkg, ver string) string {
	return strings.ToUpper(strings.TrimSpace(vulnID)) + "::" + pkg + "@" + ver
}

func (s *Service) AddTriage(ctx context.Context, projectUUID string, req TriageRequest) error {
	if err := s.checkProjectPermission(ctx, projectUUID, domain.ProjectTriage); err != nil {
		return err
	}
	cfg, err := s.stores.Rules.GetForProject(ctx, projectUUID)
	if err != nil {
		cfg, err = s.stores.Rules.Get(ctx)
		if err != nil {
			cfg = domain.DefaultRulesConfig()
		}
	}

	key := triageKey(req.VulnID, req.Pkg, req.Ver)
	filtered := make([]domain.IgnoreEntry, 0, len(cfg.Ignores))
	for _, ig := range cfg.Ignores {
		if triageKey(ig.VulnID, ig.Sub, ig.ID) != key {
			filtered = append(filtered, ig)
		}
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action != "fp" {
		action = "ignore"
	}

	entry := domain.IgnoreEntry{
		ID:      req.Ver,
		VulnID:  strings.TrimSpace(req.VulnID),
		Sub:     req.Pkg,
		Note:    req.Note,
		Action:  action,
		Scope:   "project",
		Expires: req.Expires,
	}
	cfg.Ignores = append(filtered, entry)

	return s.stores.Rules.SaveForProject(ctx, projectUUID, cfg)
}

func (s *Service) RemoveTriage(ctx context.Context, projectUUID, vulnID, pkg, ver string) error {
	if err := s.checkProjectPermission(ctx, projectUUID, domain.ProjectTriage); err != nil {
		return err
	}
	cfg, err := s.stores.Rules.GetForProject(ctx, projectUUID)
	if err != nil {
		return err
	}
	key := triageKey(vulnID, pkg, ver)
	filtered := make([]domain.IgnoreEntry, 0, len(cfg.Ignores))
	for _, ig := range cfg.Ignores {
		if triageKey(ig.VulnID, ig.Sub, ig.ID) != key {
			filtered = append(filtered, ig)
		}
	}
	cfg.Ignores = filtered
	return s.stores.Rules.SaveForProject(ctx, projectUUID, cfg)
}

func (s *Service) ListTriage(ctx context.Context, projectUUID string) ([]domain.IgnoreEntry, error) {
	if err := s.checkProjectAccess(ctx, projectUUID); err != nil {
		return nil, err
	}
	cfg, err := s.stores.Rules.GetForProject(ctx, projectUUID)
	if err != nil {
		return []domain.IgnoreEntry{}, nil
	}
	out := make([]domain.IgnoreEntry, 0)
	for _, ig := range cfg.Ignores {
		if ig.VulnID != "" {
			out = append(out, ig)
		}
	}
	return out, nil
}
