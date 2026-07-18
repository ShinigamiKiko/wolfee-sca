package httphandler

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

func TestAdminUserCRUDAndGuards(t *testing.T) {
	env := newAuthTestEnv(t, "")
	admin := env.adminToken(t)

	rec := env.do(t, http.MethodPut, "/api/v1/admin/users", admin, map[string]any{
		"username": "carol", "password": "carol-pass-123",
		"permissions": []string{"VIEW_PORTFOLIO", "VIEW_VULNERABILITY"},
	})
	if rec.Code != 201 {
		t.Fatalf("create user: expected 201, got %d body=%s", rec.Code, rec.Body.String())
	}
	var carol struct {
		ID          int64    `json:"id"`
		Permissions []string `json:"permissions"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &carol)
	if len(carol.Permissions) != 2 {
		t.Fatalf("expected 2 permissions, got %+v", carol.Permissions)
	}

	rec = env.do(t, http.MethodPut, "/api/v1/admin/users", admin, map[string]any{
		"username": "CAROL", "password": "whatever-123",
	})
	if rec.Code != 409 {
		t.Fatalf("duplicate user: expected 409, got %d", rec.Code)
	}

	rec = env.do(t, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"username": "carol", "password": "carol-pass-123",
	})
	if rec.Code != 200 {
		t.Fatalf("carol login: expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	var carolSession struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &carolSession)
	rec = env.do(t, http.MethodGet, "/api/v1/admin/users", carolSession.Token, nil)
	if rec.Code != 403 {
		t.Fatalf("carol admin access: expected 403, got %d", rec.Code)
	}

	rec = env.do(t, http.MethodPost, "/api/v1/admin/users/"+strconv.FormatInt(carol.ID, 10), admin, map[string]any{
		"active": false,
	})
	if rec.Code != 200 {
		t.Fatalf("deactivate: expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	rec = env.do(t, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"username": "carol", "password": "carol-pass-123",
	})
	if rec.Code != 401 {
		t.Fatalf("disabled user login: expected 401, got %d", rec.Code)
	}

	rec = env.do(t, http.MethodDelete, "/api/v1/admin/users/"+strconv.FormatInt(carol.ID, 10), admin, nil)
	if rec.Code != 204 {
		t.Fatalf("delete user: expected 204, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestAdminLastAdminGuards(t *testing.T) {
	env := newAuthTestEnv(t, "")
	admin := env.adminToken(t)

	rec := env.do(t, http.MethodGet, "/api/v1/admin/users", admin, nil)
	var users []struct {
		ID       int64  `json:"id"`
		Username string `json:"username"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &users)
	if len(users) != 1 || users[0].Username != "admin" {
		t.Fatalf("expected only bootstrap admin, got %+v", users)
	}
	adminID := strconv.FormatInt(users[0].ID, 10)

	rec = env.do(t, http.MethodDelete, "/api/v1/admin/users/"+adminID, admin, nil)
	if rec.Code != 400 && rec.Code != 409 {
		t.Fatalf("self/last-admin delete: expected 400/409, got %d body=%s", rec.Code, rec.Body.String())
	}

	rec = env.do(t, http.MethodGet, "/api/v1/admin/teams", admin, nil)
	var teams []struct {
		ID      int64  `json:"id"`
		Name    string `json:"name"`
		Builtin bool   `json:"builtin"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &teams)
	var adminTeamID int64
	for _, tm := range teams {
		if tm.Builtin {
			adminTeamID = tm.ID
		}
	}
	if adminTeamID == 0 {
		t.Fatal("built-in team not found")
	}
	rec = env.do(t, http.MethodPost, "/api/v1/admin/teams/"+strconv.FormatInt(adminTeamID, 10), admin, map[string]any{
		"permissions": []string{"VIEW_PORTFOLIO"},
	})
	if rec.Code != 400 {
		t.Fatalf("strip builtin team perms: expected 400, got %d body=%s", rec.Code, rec.Body.String())
	}

	rec = env.do(t, http.MethodDelete, "/api/v1/admin/teams/"+strconv.FormatInt(adminTeamID, 10), admin, nil)
	if rec.Code != 400 {
		t.Fatalf("delete builtin team: expected 400, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestAdminAPIKeyShownExactlyOnce(t *testing.T) {
	env := newAuthTestEnv(t, "")
	admin := env.adminToken(t)

	rec := env.do(t, http.MethodPut, "/api/v1/admin/teams", admin, map[string]any{
		"name": "ci", "permissions": []string{"BOM_UPLOAD"},
	})
	var team struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &team)

	rec = env.do(t, http.MethodPut, "/api/v1/admin/api-keys", admin, map[string]any{
		"teamId": team.ID, "comment": "gha",
	})
	if rec.Code != 201 {
		t.Fatalf("create key: expected 201, got %d body=%s", rec.Code, rec.Body.String())
	}
	var created struct {
		Key    string `json:"key"`
		Prefix string `json:"prefix"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if !strings.HasPrefix(created.Key, "wsca_") {
		t.Fatalf("key must start with wsca_, got %q", created.Key)
	}
	if !strings.HasPrefix(created.Key, created.Prefix) {
		t.Fatal("prefix must be a prefix of the key")
	}

	rec = env.do(t, http.MethodGet, "/api/v1/admin/api-keys", admin, nil)
	if strings.Contains(rec.Body.String(), created.Key) {
		t.Fatal("full key leaked from the list endpoint")
	}
	if !strings.Contains(rec.Body.String(), created.Prefix) {
		t.Fatal("prefix missing from the list endpoint")
	}
}

func TestAdminPermissionCatalog(t *testing.T) {
	env := newAuthTestEnv(t, "")
	admin := env.adminToken(t)
	rec := env.do(t, http.MethodGet, "/api/v1/admin/permissions", admin, nil)
	if rec.Code != 200 {
		t.Fatalf("permissions: expected 200, got %d", rec.Code)
	}
	var perms []struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &perms)
	if len(perms) != 8 {
		t.Fatalf("expected 8 permissions, got %d", len(perms))
	}
}
