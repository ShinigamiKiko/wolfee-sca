package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

const APIKeyPrefix = "wsca_"

const (
	apiKeyRandomLen  = 40
	apiKeyDisplayLen = len(APIKeyPrefix) + 8
)

const base62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func GenerateAPIKey() (full, prefix, hash string, err error) {
	buf := make([]byte, apiKeyRandomLen)
	if _, err = rand.Read(buf); err != nil {
		return "", "", "", err
	}
	var sb strings.Builder
	sb.WriteString(APIKeyPrefix)
	for _, b := range buf {
		sb.WriteByte(base62[int(b)%len(base62)])
	}
	full = sb.String()
	return full, full[:apiKeyDisplayLen], HashAPIKey(full), nil
}

func HashAPIKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func IsAPIKeyFormat(s string) bool {
	return strings.HasPrefix(s, APIKeyPrefix)
}
