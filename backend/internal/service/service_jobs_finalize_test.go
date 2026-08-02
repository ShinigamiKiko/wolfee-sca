package service

import (
	"testing"

	"sca-go/internal/domain"
)

func TestValidateFinalizedArtifactsRejectsCrossProjectRows(t *testing.T) {
	job := &domain.Job{ProjectUUID: "project-a", BOMUUID: "bom-a"}
	components := []domain.Component{{UUID: "component-a", ProjectUUID: "project-b", BOMUUID: "bom-a"}}

	if err := validateFinalizedArtifacts(job, components, nil, nil); err == nil {
		t.Fatal("expected cross-project component to be rejected")
	}
}

func TestValidateFinalizedArtifactsRejectsFindingOutsideBOM(t *testing.T) {
	job := &domain.Job{ProjectUUID: "project-a", BOMUUID: "bom-a"}
	components := []domain.Component{{UUID: "component-a", ProjectUUID: "project-a", BOMUUID: "bom-a"}}
	findings := []domain.Finding{{UUID: "finding-a", ProjectUUID: "project-a", BOMUUID: "bom-a", ComponentUUID: "component-b"}}

	if err := validateFinalizedArtifacts(job, components, findings, nil); err == nil {
		t.Fatal("expected finding with an outside component to be rejected")
	}
}

func TestValidateFinalizedArtifactsAcceptsOwnedRows(t *testing.T) {
	job := &domain.Job{ProjectUUID: "project-a", BOMUUID: "bom-a"}
	components := []domain.Component{{UUID: "component-a", ProjectUUID: "project-a", BOMUUID: "bom-a"}}
	findings := []domain.Finding{{UUID: "finding-a", ProjectUUID: "project-a", BOMUUID: "bom-a", ComponentUUID: "component-a"}}
	edges := []domain.ComponentEdge{{ProjectUUID: "project-a", BOMUUID: "bom-a"}}

	if err := validateFinalizedArtifacts(job, components, findings, edges); err != nil {
		t.Fatalf("expected owned rows to be accepted: %v", err)
	}
}
