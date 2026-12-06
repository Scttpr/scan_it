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
		roleClaim: "groups", roleMap: "scanit-admins=admin", defaultRole: "none",
	}
	if c, err := ok.client(); err != nil || c == nil {
		t.Fatalf("valid flags: %v", err)
	}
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
	} {
		if _, err := f.client(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
