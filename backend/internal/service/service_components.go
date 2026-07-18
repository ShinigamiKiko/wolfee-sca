package service

import (
	"context"

	"sca-go/internal/domain"
)

func (s *Service) GetComponents(ctx context.Context, projectUUID string) ([]domain.Component, error) {
	return s.GetComponentsForBranch(ctx, projectUUID, "")
}

func (s *Service) GetComponentsForBranch(ctx context.Context, projectUUID, branchRef string) ([]domain.Component, error) {
	ok, err := s.stores.Projects.Exists(ctx, projectUUID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrNotFound("project not found")
	}
	branch, err := s.ResolveBranch(ctx, projectUUID, branchRef)
	if err != nil {
		return nil, err
	}
	components, err := s.stores.Components.ListByProject(ctx, projectUUID)
	if err != nil {
		return nil, err
	}
	active, err := s.stores.BOMs.GetActiveByBranch(ctx, projectUUID, branch.UUID)
	if err != nil {
		return []domain.Component{}, nil
	}
	filtered := components[:0]
	for _, c := range components {
		if c.BOMUUID == active.UUID {
			filtered = append(filtered, c)
		}
	}
	return filtered, nil
}

func (s *Service) GetComponentsByBOM(ctx context.Context, bomUUID string) ([]domain.Component, error) {
	bom, err := s.stores.BOMs.GetByID(ctx, bomUUID)
	if err != nil {
		return nil, ErrNotFound("bom not found")
	}
	if err := s.checkProjectAccess(ctx, bom.ProjectUUID); err != nil {
		return nil, err
	}
	components, err := s.stores.Components.ListByProject(ctx, bom.ProjectUUID)
	if err != nil {
		return nil, err
	}
	filtered := components[:0]
	for _, c := range components {
		if c.BOMUUID == bom.UUID {
			filtered = append(filtered, c)
		}
	}
	if filtered == nil {
		return []domain.Component{}, nil
	}
	return filtered, nil
}

func (s *Service) GetComponentByUUID(ctx context.Context, componentUUID string) (domain.Component, error) {
	projects, err := s.stores.Projects.List(ctx)
	if err != nil {
		return domain.Component{}, err
	}
	for _, p := range projects {
		if err := s.checkProjectAccess(ctx, p.UUID); err != nil {
			continue
		}
		components, err := s.stores.Components.ListByProject(ctx, p.UUID)
		if err != nil {
			continue
		}
		for _, c := range components {
			if c.UUID == componentUUID {
				return c, nil
			}
		}
	}
	return domain.Component{}, ErrNotFound("component not found")
}

func (s *Service) ListEdges(ctx context.Context, projectUUID string) ([]domain.ComponentEdge, error) {
	return s.ListEdgesForBranch(ctx, projectUUID, "")
}

func (s *Service) ListEdgesForBranch(ctx context.Context, projectUUID, branchRef string) ([]domain.ComponentEdge, error) {
	if s.stores.Edges == nil {
		return []domain.ComponentEdge{}, nil
	}
	branch, err := s.ResolveBranch(ctx, projectUUID, branchRef)
	if err != nil {
		return nil, err
	}
	active, err := s.stores.BOMs.GetActiveByBranch(ctx, projectUUID, branch.UUID)
	if err != nil {
		return []domain.ComponentEdge{}, nil
	}
	edges, err := s.stores.Edges.ListByProject(ctx, projectUUID)
	if err != nil {
		return nil, err
	}
	out := edges[:0]
	for _, edge := range edges {
		if edge.BOMUUID == active.UUID {
			out = append(out, edge)
		}
	}
	return out, nil
}

func (s *Service) ListEdgeParents(ctx context.Context, projectUUID, childPurl string) ([]domain.ComponentEdge, error) {
	return s.ListEdgeParentsForBranch(ctx, projectUUID, "", childPurl)
}

func (s *Service) ListEdgeParentsForBranch(ctx context.Context, projectUUID, branchRef, childPurl string) ([]domain.ComponentEdge, error) {
	if s.stores.Edges == nil {
		return []domain.ComponentEdge{}, nil
	}
	branch, err := s.ResolveBranch(ctx, projectUUID, branchRef)
	if err != nil {
		return nil, err
	}
	active, err := s.stores.BOMs.GetActiveByBranch(ctx, projectUUID, branch.UUID)
	if err != nil {
		return []domain.ComponentEdge{}, nil
	}
	edges, err := s.stores.Edges.ListParents(ctx, projectUUID, childPurl)
	if err != nil {
		return nil, err
	}
	out := edges[:0]
	for _, edge := range edges {
		if edge.BOMUUID == active.UUID {
			out = append(out, edge)
		}
	}
	return out, nil
}

func (s *Service) ListEdgeChildren(ctx context.Context, projectUUID, parentPurl string) ([]domain.ComponentEdge, error) {
	return s.ListEdgeChildrenForBranch(ctx, projectUUID, "", parentPurl)
}

func (s *Service) ListEdgeChildrenForBranch(ctx context.Context, projectUUID, branchRef, parentPurl string) ([]domain.ComponentEdge, error) {
	if s.stores.Edges == nil {
		return []domain.ComponentEdge{}, nil
	}
	branch, err := s.ResolveBranch(ctx, projectUUID, branchRef)
	if err != nil {
		return nil, err
	}
	active, err := s.stores.BOMs.GetActiveByBranch(ctx, projectUUID, branch.UUID)
	if err != nil {
		return []domain.ComponentEdge{}, nil
	}
	edges, err := s.stores.Edges.ListChildren(ctx, projectUUID, parentPurl)
	if err != nil {
		return nil, err
	}
	out := edges[:0]
	for _, edge := range edges {
		if edge.BOMUUID == active.UUID {
			out = append(out, edge)
		}
	}
	return out, nil
}
