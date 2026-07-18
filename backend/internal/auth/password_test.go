package auth

import "testing"

func TestPasswordHashAndCheck(t *testing.T) {
	hash, err := HashPassword("s3cret-pass")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if hash == "s3cret-pass" {
		t.Fatal("hash must not equal the plaintext")
	}
	if !CheckPassword(hash, "s3cret-pass") {
		t.Fatal("correct password must verify")
	}
	if CheckPassword(hash, "wrong-pass") {
		t.Fatal("wrong password must not verify")
	}
	if CheckPassword("", "anything") {
		t.Fatal("empty hash (LDAP user) must never verify")
	}
}
