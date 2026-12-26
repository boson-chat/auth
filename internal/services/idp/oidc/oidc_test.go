package oidc

import (
	"net/url"
	"testing"

	"golang.org/x/oauth2"
)

func TestNormalize(t *testing.T) {
	k := Kind{}
	out, err := k.Normalize(map[string]any{"issuer": " https://accounts.google.com ", "client_id": "abc", "scopes": []any{"email"}})
	if err != nil {
		t.Fatal(err)
	}
	if out["issuer"] != "https://accounts.google.com" || len(out["scopes"].([]any)) != 2 || out["scopes"].([]any)[0] != "openid" {
		t.Fatalf("normalized: %v", out)
	}
	if out, _ := k.Normalize(map[string]any{"issuer": "http://127.0.0.1:5556/dex", "client_id": "a"}); out == nil {
		t.Error("loopback http issuer rejected")
	}
	for _, bad := range []map[string]any{
		{"client_id": "a"},
		{"issuer": "https://x"},
		{"issuer": "http://idp.example.com", "client_id": "a"},
		{"issuer": "https://x?y=1", "client_id": "a"},
		{"issuer": "https://x", "client_id": "a", "client_secret_env": "X"},
		{"issuer": "https://x", "client_id": "a", "scopes": []any{"two words"}},
		{"issuer": "https://x", "client_id": "a", "password_reset_url": "http://id.example/reset"},
		{"issuer": "https://x", "client_id": "a", "password_reset_params": map[string]any{"redirect_uri": "https://evil.example/"}},
		{"issuer": "https://x", "client_id": "a", "password_reset_params": map[string]any{"first_screen": 1}},
		{"issuer": "https://x", "client_id": "a", "password_reset_params": map[string]any{"first_screen": []any{"a"}}},
		{"issuer": "https://x", "client_id": "a", "password_reset_params": "first_screen=reset_password"},
	} {
		if _, err := k.Normalize(bad); err == nil {
			t.Errorf("Normalize(%v) accepted", bad)
		}
	}
	if _, err := (Kind{AllowHTTP: true}).Normalize(map[string]any{"issuer": "http://keycloak:8080/realms/boson", "client_id": "a"}); err != nil {
		t.Errorf("AllowHTTP: %v", err)
	}
}

func TestNormalizePasswordReset(t *testing.T) {
	out, err := Kind{}.Normalize(map[string]any{"issuer": "https://id.example/oidc", "client_id": "a",
		"password_reset_url": " https://id.example/reset ", "password_reset_params": map[string]any{"first_screen": "reset_password"}})
	if err != nil {
		t.Fatal(err)
	}
	if out["password_reset_url"] != "https://id.example/reset" || out["password_reset_params"].(map[string]any)["first_screen"] != "reset_password" {
		t.Fatalf("normalized: %v", out)
	}
	c, err := parseConfig(out)
	if err != nil || c.URL != "https://id.example/reset" || c.Params["first_screen"] != "reset_password" {
		t.Fatalf("parsed back: %+v %v", c, err)
	}
	// Absent keys stay absent.
	out, _ = Kind{}.Normalize(map[string]any{"issuer": "https://id.example/oidc", "client_id": "a", "password_reset_params": map[string]any{}})
	if _, ok := out["password_reset_params"]; ok {
		t.Fatalf("empty params stored: %v", out)
	}
	if _, ok := out["password_reset_url"]; ok {
		t.Fatalf("empty url stored: %v", out)
	}
}

func TestResetOptions(t *testing.T) {
	cfg := &oauth2.Config{ClientID: "c", RedirectURL: "https://auth.example.com/cb", Endpoint: oauth2.Endpoint{AuthURL: "https://id.example/oidc/auth"}}
	q := func(params map[string]string) url.Values {
		u, err := url.Parse(cfg.AuthCodeURL("st", resetOptions(params)...))
		if err != nil {
			t.Fatal(err)
		}
		return u.Query()
	}
	v := q(map[string]string{"first_screen": "reset_password"})
	if v.Get("first_screen") != "reset_password" || v.Get("prompt") != "login" || v.Get("state") != "st" || v.Get("client_id") != "c" {
		t.Fatalf("%v", v)
	}
	if v := q(nil); v.Get("prompt") != "login" {
		t.Fatalf("no params: %v", v)
	}
	if v := q(map[string]string{"prompt": "consent"}); v.Get("prompt") != "consent" || len(v["prompt"]) != 1 {
		t.Fatalf("prompt override: %v", v)
	}
	// Protocol parameters never pass, even if stored somehow.
	if v := q(map[string]string{"redirect_uri": "https://evil.example/", "state": "x"}); v.Get("redirect_uri") != cfg.RedirectURL || v.Get("state") != "st" {
		t.Fatalf("protocol override: %v", v)
	}
}

func TestIdentityFromClaims(t *testing.T) {
	p := &Provider{cfg: Config{UsernameClaim: "login"}}
	x := p.identityFrom("sub1", map[string]any{"email": " A@B.c ", "email_verified": "true", "name": "Al", "preferred_username": "al", "login": "al2"})
	if x.Subject != "sub1" || x.Email != "A@B.c" || !x.EmailVerified || x.DisplayName != "Al" || x.PreferredUsername != "al2" {
		t.Fatalf("%+v", x)
	}
	x = (&Provider{}).identityFrom("s", map[string]any{"nickname": "nick", "email_verified": false})
	if x.PreferredUsername != "nick" || x.EmailVerified {
		t.Fatalf("%+v", x)
	}
}
