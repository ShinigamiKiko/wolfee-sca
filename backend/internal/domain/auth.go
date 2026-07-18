package domain

import "time"

type UserType string

const (
	UserTypeManaged UserType = "MANAGED"
	UserTypeLDAP    UserType = "LDAP"
)

type User struct {
	ID                  int64      `json:"id"`
	Username            string     `json:"username"`
	PasswordHash        string     `json:"-"`
	Type                UserType   `json:"type"`
	Email               string     `json:"email,omitempty"`
	Fullname            string     `json:"fullname,omitempty"`
	ForcePasswordChange bool       `json:"forcePasswordChange"`
	Active              bool       `json:"active"`
	CreatedAt           time.Time  `json:"createdAt"`
	LastLogin           *time.Time `json:"lastLogin,omitempty"`
}

type Team struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Builtin   bool      `json:"builtin"`
	CreatedAt time.Time `json:"createdAt"`
}

type APIKey struct {
	ID        int64      `json:"id"`
	TeamID    int64      `json:"teamId"`
	KeyHash   string     `json:"-"`
	Prefix    string     `json:"prefix"`
	Comment   string     `json:"comment,omitempty"`
	CreatedAt time.Time  `json:"createdAt"`
	LastUsed  *time.Time `json:"lastUsed,omitempty"`
}
