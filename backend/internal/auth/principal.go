package auth

import "context"

type Principal struct {
	UserID   int64
	Username string
	IsAPIKey bool

	TeamIDs []int64

	Permissions map[Permission]bool

	ForcePasswordChange bool

	Superuser bool
}

func (p *Principal) Has(perm Permission) bool {
	if p == nil {
		return false
	}
	if p.Superuser {
		return true
	}
	return p.Permissions[perm]
}

func (p *Principal) BypassACL() bool {
	if p == nil {
		return false
	}
	return p.Superuser || p.Has(AccessManagement)
}

type ctxKey struct{}

func WithPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

func PrincipalFrom(ctx context.Context) *Principal {
	p, _ := ctx.Value(ctxKey{}).(*Principal)
	return p
}
