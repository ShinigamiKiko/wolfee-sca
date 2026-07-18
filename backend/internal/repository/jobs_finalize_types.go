package repository

import (
	"context"

	"sca-go/internal/domain"
)

type FinalizeProcessedBOMInput struct {
	ProjectUUID          string
	BranchUUID           string
	BOMUUID              string
	Components           []domain.Component
	Findings             []domain.Finding
	Edges                []domain.ComponentEdge
	Summary              domain.ImportSummary
	FinalStatus          domain.BOMStatus
	SupersedePartialOnly bool
}

type AtomicJobFinalizer interface {
	FinalizeProcessedBOM(ctx context.Context, in FinalizeProcessedBOMInput) error
}
