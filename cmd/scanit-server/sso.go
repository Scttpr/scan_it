package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"scanit.local/scanit/internal/server/sso"
)

// ssoFlags are the single sign-on flags of serve. Single sign-on is off
// unless --oidc-issuer is given.
type ssoFlags struct {
	issuer, clientID, secretFile, redirectURL, scopes string
	roleClaim, roleMap, defaultRole, name, postLogout string
	localAdminsOnly                                   bool
}

func (f *ssoFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.issuer, "oidc-issuer", "", "OpenID Connect issuer URL (https); single sign-on is off when empty")
	fs.StringVar(&f.clientID, "oidc-client-id", "", "client id registered at the identity provider")
	fs.StringVar(&f.secretFile, "oidc-client-secret-file", "", "file containing the client secret")
	fs.StringVar(&f.redirectURL, "oidc-redirect-url", "", "https://<this server>/auth/oidc/callback, registered at the identity provider")
	fs.StringVar(&f.scopes, "oidc-scopes", "openid,profile,email", "comma separated scopes requested (openid is always included)")
	fs.StringVar(&f.roleClaim, "oidc-role-claim", "groups", "ID token claim mapped to a role (a dotted name reaches into objects: realm_access.roles)")
	fs.StringVar(&f.roleMap, "oidc-role-map", "", "comma separated <claim value>=<viewer|operator|admin>; the highest match wins")
	fs.StringVar(&f.defaultRole, "oidc-default-role", "none", "role when no --oidc-role-map value matches: none (refuse), viewer or operator")
	fs.StringVar(&f.name, "oidc-name", "single sign-on", "provider name on the sign-in button")
	fs.StringVar(&f.postLogout, "oidc-post-logout-redirect-url", "", "where the identity provider sends the browser after sign-out (optional, registered there)")
	fs.BoolVar(&f.localAdminsOnly, "local-login-admins-only", false, "with single sign-on: refuse password sign-in to local accounts that are not admins (break-glass admin only)")
}

// client builds the relying party, or nil when single sign-on is off.
func (f *ssoFlags) client() (*sso.Client, error) {
	if f.issuer == "" {
		if f.clientID != "" || f.secretFile != "" || f.redirectURL != "" || f.roleMap != "" {
			return nil, errors.New("--oidc-* flags given without --oidc-issuer")
		}
		if f.localAdminsOnly {
			return nil, errors.New("--local-login-admins-only needs single sign-on (--oidc-issuer): otherwise only admins could sign in")
		}
		return nil, nil
	}
	if f.secretFile == "" {
		return nil, errors.New("--oidc-client-secret-file is required")
	}
	data, err := os.ReadFile(f.secretFile) //nolint:gosec // operator-chosen file
	if err != nil {
		return nil, fmt.Errorf("read --oidc-client-secret-file: %w", err)
	}
	roles, err := sso.ParseRoleMap(f.roleMap)
	if err != nil {
		return nil, err
	}
	def := f.defaultRole
	if def == "none" {
		def = ""
	}
	return sso.New(sso.Config{
		Issuer: f.issuer, ClientID: f.clientID, ClientSecret: strings.TrimSpace(string(data)),
		RedirectURL: f.redirectURL, Scopes: strings.Split(f.scopes, ","), RoleClaim: f.roleClaim,
		RoleMap: roles, DefaultRole: def, Name: f.name, PostLogoutRedirectURL: f.postLogout,
	})
}
