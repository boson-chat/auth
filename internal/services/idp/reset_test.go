package idp

import (
	"strings"
	"testing"
)

func TestNormalizePasswordReset(t *testing.T) {
	got, err := NormalizePasswordReset(PasswordReset{URL: " https://id.example/reset?x=1 ", Params: map[string]string{"first_screen": "reset_password", "prompt": "consent"}}, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if got.URL != "https://id.example/reset?x=1" || got.Params["first_screen"] != "reset_password" {
		t.Fatalf("%+v", got)
	}
	if got, err := NormalizePasswordReset(PasswordReset{Params: map[string]string{}}, false, false); err != nil || got.Params != nil || got.URL != "" {
		t.Fatalf("empty: %+v %v", got, err)
	}
	for _, ok := range []PasswordReset{
		{URL: "http://127.0.0.1:3001/forgot"},
		{URL: "http://localhost/forgot"},
	} {
		if _, err := NormalizePasswordReset(ok, false, false); err != nil {
			t.Errorf("%+v: %v", ok, err)
		}
	}
	if _, err := NormalizePasswordReset(PasswordReset{URL: "http://id.example/forgot"}, false, true); err != nil {
		t.Errorf("allowHTTP: %v", err)
	}
	for _, bad := range []struct {
		r      PasswordReset
		params bool
	}{
		{PasswordReset{URL: "http://id.example/forgot"}, true},
		{PasswordReset{URL: "javascript:alert(1)"}, true},
		{PasswordReset{URL: "/forgot"}, true},
		{PasswordReset{URL: "https://user:pw@id.example/"}, true},
		{PasswordReset{URL: "https://id.example/a b"}, true},
		{PasswordReset{URL: "https://id.example/" + strings.Repeat("a", 1100)}, true},
		{PasswordReset{Params: map[string]string{"first_screen": "reset_password"}}, false}, // SAML
		{PasswordReset{Params: map[string]string{"client_id": "x"}}, true},
		{PasswordReset{Params: map[string]string{"Redirect_URI": "https://evil.example/"}}, true},
		{PasswordReset{Params: map[string]string{"code_challenge_x": "x"}}, true},
		{PasswordReset{Params: map[string]string{"scope": "openid admin"}}, true},
		{PasswordReset{Params: map[string]string{"state": "x"}}, true},
		{PasswordReset{Params: map[string]string{"nonce": "x"}}, true},
		{PasswordReset{Params: map[string]string{"response_type": "token"}}, true},
		{PasswordReset{Params: map[string]string{"two words": "x"}}, true},
		{PasswordReset{Params: map[string]string{"a": "line\nbreak"}}, true},
		{PasswordReset{Params: map[string]string{"a": strings.Repeat("x", 300)}}, true},
		{PasswordReset{Params: map[string]string{"a": "1", "b": "1", "c": "1", "d": "1", "e": "1", "f": "1", "g": "1", "h": "1", "i": "1", "j": "1", "k": "1"}}, true},
	} {
		if _, err := NormalizePasswordReset(bad.r, bad.params, false); err == nil {
			t.Errorf("accepted %+v (params allowed: %v)", bad.r, bad.params)
		}
	}
}
