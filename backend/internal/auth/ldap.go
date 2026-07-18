package auth

import (
	"crypto/tls"
	"errors"
	"fmt"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

type LDAPConfig struct {
	Enabled            bool
	URL                string
	StartTLS           bool
	InsecureSkipVerify bool
	BindDN             string
	BindPassword       string
	BaseDN             string
	UserFilter         string
	AttrMail           string
	AttrFullname       string
}

type LDAPUserInfo struct {
	DN       string
	Username string
	Mail     string
	Fullname string
}

type LDAPAuthenticator interface {
	Authenticate(username, password string) (*LDAPUserInfo, error)
}

type LDAPClient struct {
	cfg LDAPConfig
}

func NewLDAPClient(cfg LDAPConfig) *LDAPClient { return &LDAPClient{cfg: cfg} }

var ErrLDAPUserNotFound = errors.New("ldap: user not found")
var ErrLDAPBadCredentials = errors.New("ldap: invalid credentials")

func (c *LDAPClient) Authenticate(username, password string) (*LDAPUserInfo, error) {
	if strings.TrimSpace(password) == "" {
		return nil, ErrLDAPBadCredentials
	}

	conn, err := c.dial()
	if err != nil {
		return nil, fmt.Errorf("ldap dial: %w", err)
	}
	defer conn.Close()

	if err := conn.Bind(c.cfg.BindDN, c.cfg.BindPassword); err != nil {
		return nil, fmt.Errorf("ldap service bind: %w", err)
	}

	filter := fmt.Sprintf(c.cfg.UserFilter, ldap.EscapeFilter(username))
	req := ldap.NewSearchRequest(
		c.cfg.BaseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 10, false,
		filter,
		[]string{"dn", c.cfg.AttrMail, c.cfg.AttrFullname},
		nil,
	)
	res, err := conn.Search(req)
	if err != nil {
		return nil, fmt.Errorf("ldap search: %w", err)
	}
	if len(res.Entries) == 0 {
		return nil, ErrLDAPUserNotFound
	}
	if len(res.Entries) > 1 {
		return nil, fmt.Errorf("ldap: filter %q matched %d entries, expected exactly 1", filter, len(res.Entries))
	}

	entry := res.Entries[0]
	if err := conn.Bind(entry.DN, password); err != nil {
		return nil, ErrLDAPBadCredentials
	}

	return &LDAPUserInfo{
		DN:       entry.DN,
		Username: username,
		Mail:     entry.GetAttributeValue(c.cfg.AttrMail),
		Fullname: entry.GetAttributeValue(c.cfg.AttrFullname),
	}, nil
}

func (c *LDAPClient) dial() (*ldap.Conn, error) {
	var opts []ldap.DialOpt
	if strings.HasPrefix(c.cfg.URL, "ldaps://") || c.cfg.StartTLS {
		opts = append(opts, ldap.DialWithTLSConfig(&tls.Config{
			InsecureSkipVerify: c.cfg.InsecureSkipVerify, //nolint:gosec // operator opt-in for self-signed labs
		}))
	}
	conn, err := ldap.DialURL(c.cfg.URL, opts...)
	if err != nil {
		return nil, err
	}
	if c.cfg.StartTLS && !strings.HasPrefix(c.cfg.URL, "ldaps://") {
		if err := conn.StartTLS(&tls.Config{InsecureSkipVerify: c.cfg.InsecureSkipVerify}); err != nil { //nolint:gosec
			conn.Close()
			return nil, fmt.Errorf("ldap starttls: %w", err)
		}
	}
	return conn, nil
}
