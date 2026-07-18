package auth

import (
	"strings"
	"testing"
)

func TestGenerateAPIKeyFormat(t *testing.T) {
	full, prefix, hash, err := GenerateAPIKey()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if !strings.HasPrefix(full, APIKeyPrefix) {
		t.Fatalf("key %q must start with %q", full, APIKeyPrefix)
	}
	if len(full) != len(APIKeyPrefix)+apiKeyRandomLen {
		t.Fatalf("unexpected key length %d", len(full))
	}
	if !strings.HasPrefix(full, prefix) || len(prefix) != apiKeyDisplayLen {
		t.Fatalf("prefix %q must be the first %d chars of the key", prefix, apiKeyDisplayLen)
	}
	if hash != HashAPIKey(full) {
		t.Fatal("returned hash must equal HashAPIKey(full)")
	}
	if len(hash) != 64 {
		t.Fatalf("expected sha256 hex (64 chars), got %d", len(hash))
	}
	if !IsAPIKeyFormat(full) {
		t.Fatal("generated key must satisfy IsAPIKeyFormat")
	}
}

func TestGenerateAPIKeyUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		full, _, _, err := GenerateAPIKey()
		if err != nil {
			t.Fatalf("generate: %v", err)
		}
		if seen[full] {
			t.Fatal("duplicate key generated")
		}
		seen[full] = true
	}
}

func TestIsAPIKeyFormat(t *testing.T) {
	if IsAPIKeyFormat("eyJhbGciOi...") {
		t.Fatal("JWT must not look like an api key")
	}
	if !IsAPIKeyFormat("wsca_abc") {
		t.Fatal("wsca_ prefix must be detected")
	}
}
