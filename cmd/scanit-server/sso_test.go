package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSSOFlags(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ok := ssoFlags{
		issuer: "https://idp.example.com", clientID: "scanit", secretFile: secret,
		redirectURL: "https://scanit.example.com/auth/oidc/callback", scopes: "openid,profile,email",
		roleClaim: "groups", roleMap: "scanit-admins=admin", defaultRole: "none", roleSource: "claim",
	}
	if c, err := ok.client(); err != nil || c == nil || c.AppManagedRoles() {
		t.Fatalf("valid flags: %v", err)
	}
	// app is the default: no role map needed, an optional entry gate
	app := ok
	app.roleSource, app.roleMap, app.allowedGroups = "", "", " scanit-users, staff ,"
	if c, err := app.client(); err != nil || c == nil || !c.AppManagedRoles() || c.MaxPending() != 500 {
		t.Fatalf("app mode: %v", err)
	}
	app.maxPending = 50
	if c, err := app.client(); err != nil || c.MaxPending() != 50 {
		t.Fatalf("--oidc-max-pending: %v", err)
	}
	app.maxPending = 0
	if c, err := (&ssoFlags{}).client(); err != nil || c != nil {
		t.Fatalf("off by default: %v %v", c, err)
	}
	for name, f := range map[string]ssoFlags{
		"client id without issuer":          {clientID: "x"},
		"admins only without SSO":           {localAdminsOnly: true},
		"no secret file":                    func() ssoFlags { f := ok; f.secretFile = ""; return f }(),
		"missing secret file":               func() ssoFlags { f := ok; f.secretFile = secret + ".nope"; return f }(),
		"bad role map":                      func() ssoFlags { f := ok; f.roleMap = "x=root"; return f }(),
		"default admin":                     func() ssoFlags { f := ok; f.defaultRole = "admin"; return f }(),
		"no map and no default":             func() ssoFlags { f := ok; f.roleMap = ""; return f }(),
		"redirect URL elsewhere than /auth": func() ssoFlags { f := ok; f.redirectURL = "https://scanit.example.com/cb"; return f }(),
		"role map in app mode":              func() ssoFlags { f := ok; f.roleSource = "app"; return f }(),
		"default role in app mode":          func() ssoFlags { f := app; f.defaultRole = "viewer"; return f }(),
		"allowed groups in claim mode":      func() ssoFlags { f := ok; f.allowedGroups = "staff"; return f }(),
		"unknown role source":               func() ssoFlags { f := app; f.roleSource = "ldap"; return f }(),
		"allowed groups without issuer":     {allowedGroups: "staff"},
		"pending bound too large":           func() ssoFlags { f := app; f.maxPending = 200000; return f }(),
		"negative pending bound":            func() ssoFlags { f := app; f.maxPending = -5; return f }(),
	} {
		if _, err := f.client(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
