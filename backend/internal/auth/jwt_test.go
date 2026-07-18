package auth

import (
	"testing"
	"time"
)

func TestJWTIssueVerifyRoundtrip(t *testing.T) {
	issuer := NewTokenIssuer([]byte("test-secret"), time.Hour)
	tok, err := issuer.Issue(42, "alice")
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	id, username, err := issuer.Verify(tok)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if id != 42 || username != "alice" {
		t.Fatalf("expected 42/alice, got %d/%s", id, username)
	}
}

func TestJWTExpiredTokenRejected(t *testing.T) {
	issuer := NewTokenIssuer([]byte("test-secret"), -time.Minute)
	tok, err := issuer.Issue(1, "bob")
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if _, _, err := issuer.Verify(tok); err == nil {
		t.Fatal("expected expired token to be rejected")
	}
}

func TestJWTWrongSecretRejected(t *testing.T) {
	issuer := NewTokenIssuer([]byte("secret-a"), time.Hour)
	tok, _ := issuer.Issue(1, "bob")
	other := NewTokenIssuer([]byte("secret-b"), time.Hour)
	if _, _, err := other.Verify(tok); err == nil {
		t.Fatal("expected wrong-secret token to be rejected")
	}
}

func TestJWTGarbageRejected(t *testing.T) {
	issuer := NewTokenIssuer([]byte("test-secret"), time.Hour)
	for _, garbage := range []string{"", "not.a.jwt", "wsca_lookslikeanapikey"} {
		if _, _, err := issuer.Verify(garbage); err == nil {
			t.Fatalf("expected garbage %q to be rejected", garbage)
		}
	}
}
