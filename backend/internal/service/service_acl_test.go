package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"sca-go/internal/auth"
	"sca-go/internal/domain"
	"sca-go/internal/repository"
)

type aclScanner struct{}

func (aclScanner) Scan(context.Context, string, string, string) (ScanResult, error) {
	return ScanResult{}, nil
}

type aclRules struct{}

func (aclRules) EvaluatePreScan(string, domain.RulesConfig) domain.GateResult {
	return domain.GateResult{Gate: "pass", FinalAction: "allow", Pipeline: "passed"}
}
func (aclRules) EvaluatePostScan([]domain.Vulnerability, bool, bool, domain.RulesConfig, domain.GateResult) domain.GateResult {
	return domain.GateResult{Gate: "pass", FinalAction: "allow", Pipeline: "passed"}
}

func newACLTestService(t *testing.T) (*Service, Stores) {
	t.Helper()
	users, teams := repository.NewMemAuthStores()
	stores := Stores{
		Projects:      repository.NewMemProjectRepo(),
		BOMs:          repository.NewMemBOMRepo(),
		Components:    repository.NewMemComponentRepo(),
		Findings:      repository.NewMemFindingRepo(),
		AnalysisAudit: repository.NewMemAnalysisAuditRepo(),
		Jobs:          repository.NewMemJobRepo(),
		Rules:         repository.NewMemRulesRepo(),
		ImageScans:    repository.NewMemImageScanRepo(),
		Users:         users,
		Teams:         teams,
		APIKeys:       repository.NewMemAPIKeyRepo(),
		ACL:           repository.NewMemACLRepo(),
		Secrets:       repository.NewMemSecretsRepo(),
	}
	svc := New(stores, aclScanner{}, aclRules{})
	svc.SetAuth(auth.NewTokenIssuer([]byte("t"), time.Hour), nil, "")
	return svc, stores
}

func principalCtx(teamIDs []int64, perms ...auth.Permission) context.Context {
	set := map[auth.Permission]bool{}
	for _, p := range perms {
		set[p] = true
	}
	return auth.WithPrincipal(context.Background(), &auth.Principal{
		UserID: 99, Username: "test", TeamIDs: teamIDs, Permissions: set,
	})
}

func mustCreateProject(t *testing.T, stores Stores, uuid, name string) {
	t.Helper()
	if err := stores.Projects.Create(context.Background(), domain.Project{
		UUID: uuid, Name: name, CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("create project: %v", err)
	}
}

const (
	projAUUID = "aaaaaaaa-0000-0000-0000-000000000001"
	projBUUID = "bbbbbbbb-0000-0000-0000-000000000002"
)

func TestACLTeamIsolation(t *testing.T) {
	svc, stores := newACLTestService(t)
	mustCreateProject(t, stores, projAUUID, "team-a-project")
	mustCreateProject(t, stores, projBUUID, "team-b-project")
	_ = stores.ACL.GrantAccess(context.Background(), projAUUID, 1)
	_ = stores.ACL.GrantAccess(context.Background(), projBUUID, 2)

	ctxA := principalCtx([]int64{1}, auth.ViewPortfolio)

	list, err := svc.ListProjects(ctxA)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 1 || list[0].UUID != projAUUID {
		t.Fatalf("expected only proj-a, got %+v", list)
	}

	if _, err := svc.GetProject(ctxA, projAUUID); err != nil {
		t.Fatalf("own project: %v", err)
	}
	_, err = svc.GetProject(ctxA, projBUUID)
	var appErr AppError
	if !errors.As(err, &appErr) || appErr.Code != 403 {
		t.Fatalf("foreign project: expected 403 AppError, got %v", err)
	}
}

func TestACLAccessManagementBypasses(t *testing.T) {
	svc, stores := newACLTestService(t)
	mustCreateProject(t, stores, projAUUID, "someones-project")
	_ = stores.ACL.GrantAccess(context.Background(), projAUUID, 1)

	ctxAdmin := principalCtx([]int64{2}, auth.AccessManagement)
	list, err := svc.ListProjects(ctxAdmin)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("admin must see all projects, got %+v", list)
	}
	if _, err := svc.GetProject(ctxAdmin, projAUUID); err != nil {
		t.Fatalf("admin get: %v", err)
	}
}

func TestACLNilPrincipalAllows(t *testing.T) {
	svc, stores := newACLTestService(t)
	mustCreateProject(t, stores, projAUUID, "worker-project")
	if _, err := svc.GetProject(context.Background(), projAUUID); err != nil {
		t.Fatalf("nil principal must bypass ACL: %v", err)
	}
}

func TestACLCreateProjectAutoGrantsCreatorTeams(t *testing.T) {
	svc, stores := newACLTestService(t)
	ctxKey := auth.WithPrincipal(context.Background(), &auth.Principal{
		Username: "api-key:wsca_test", IsAPIKey: true,
		TeamIDs:     []int64{7},
		Permissions: map[auth.Permission]bool{auth.PortfolioManagement: true, auth.BOMUpload: true, auth.ViewPortfolio: true},
	})

	created, err := svc.CreateProject(ctxKey, domain.Project{Name: "ci-created"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	ok, err := stores.ACL.HasAccess(context.Background(), created.UUID, []int64{7})
	if err != nil || !ok {
		t.Fatalf("creator team must be auto-granted (ok=%v err=%v)", ok, err)
	}

	if _, err := svc.GetProject(ctxKey, created.UUID); err != nil {
		t.Fatalf("creator team access after create: %v", err)
	}
}

type fakeLDAP struct {
	user string
	pass string
}

func (f fakeLDAP) Authenticate(username, password string) (*auth.LDAPUserInfo, error) {
	if username == f.user && password == f.pass {
		return &auth.LDAPUserInfo{
			DN: "cn=" + username, Username: username,
			Mail: username + "@corp.example", Fullname: "LDAP " + username,
		}, nil
	}
	if username != f.user {
		return nil, auth.ErrLDAPUserNotFound
	}
	return nil, auth.ErrLDAPBadCredentials
}

func TestLoginLDAPAutoProvision(t *testing.T) {
	svc, stores := newACLTestService(t)
	svc.SetAuth(auth.NewTokenIssuer([]byte("t"), time.Hour), fakeLDAP{user: "jdoe", pass: "ldap-pass"}, "")

	res, err := svc.Login(context.Background(), "jdoe", "ldap-pass")
	if err != nil {
		t.Fatalf("ldap login: %v", err)
	}
	if res.Token == "" {
		t.Fatal("expected a session token")
	}
	u, err := stores.Users.GetByUsername(context.Background(), "jdoe")
	if err != nil || u == nil {
		t.Fatalf("ldap user must be auto-provisioned (err=%v)", err)
	}
	if u.Type != domain.UserTypeLDAP || u.PasswordHash != "" {
		t.Fatalf("provisioned user must be LDAP type without password hash, got %+v", u)
	}
	if len(res.User.Permissions) != 0 {
		t.Fatalf("fresh LDAP user must have no permissions, got %+v", res.User.Permissions)
	}

	if _, err := svc.Login(context.Background(), "jdoe", "nope"); err == nil {
		t.Fatal("wrong ldap password must fail")
	}

	err = svc.ChangePassword(context.Background(), u.ID, "ldap-pass", "irrelevant-123")
	var appErr AppError
	if !errors.As(err, &appErr) || appErr.Code != 403 {
		t.Fatalf("ldap change-password: expected 403, got %v", err)
	}
}
