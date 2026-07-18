package service

import (
	"context"
	"strings"
	"testing"

	"sca-go/internal/domain"
	"sca-go/internal/repository"
)

func TestCreateProjectRejectsCyrillicName(t *testing.T) {
	stores := newTestStores(repository.NewMemRulesRepo())
	svc := New(stores, fakeScanner{}, passRules{})

	_, err := svc.CreateProject(context.Background(), domain.Project{
		Name:       "проект-api",
		Classifier: "APPLICATION",
	})
	if err == nil {
		t.Fatalf("expected validation error for Cyrillic project name")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "cyrillic") {
		t.Fatalf("expected cyrillic validation error, got: %v", err)
	}
}

func TestCreateProjectAcceptsLatinName(t *testing.T) {
	stores := newTestStores(repository.NewMemRulesRepo())
	svc := New(stores, fakeScanner{}, passRules{})

	got, err := svc.CreateProject(context.Background(), domain.Project{
		Name:       "project-api",
		Classifier: "APPLICATION",
	})
	if err != nil {
		t.Fatalf("expected latin project name to be accepted, got error: %v", err)
	}
	if got.Name != "project-api" {
		t.Fatalf("unexpected project name: %q", got.Name)
	}
}
