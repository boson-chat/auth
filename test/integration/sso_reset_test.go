package integration

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/oauth2-proxy/mockoidc"
)

// Forgot password for an account that signs in only through an identity
// provider points it to the provider (docs/sso.md#password-reset).
func TestSSOPasswordReset(t *testing.T) {
	e := newEnv(t)
	adminAT := e.adminToken("ssoadmin")
	m := mockIdP(t)
	pid := e.oidcProvider(adminAT, "mock", m, map[string]any{"trust_email": true})
	startURL := e.cfg.HTTPConfig.PublicURL + "/v1/sso/mock/start"

	// The new config keys are validated, settable and readable.
	for _, bad := range []map[string]any{
		{"password_reset_url": "http://id.example/reset"},
		{"password_reset_url": "not a url"},
		{"password_reset_params": map[string]any{"client_id": "other"}},
		{"password_reset_params": map[string]any{"redirect_uri": "https://evil.example/cb"}},
		{"password_reset_params": map[string]any{"first_screen": 1}},
	} {
		e.expect(e.api("PATCH", "/v1/admin/sso/providers/"+pid, map[string]any{"config": bad}, bearer(adminAT)), 400, "")
	}
	r := e.api("PATCH", "/v1/admin/sso/providers/"+pid, map[string]any{"config": map[string]any{
		"password_reset_params": map[string]any{"first_screen": "reset_password"}}}, bearer(adminAT))
	e.expect(r, 200, "")
	if cfg := r.body["provider"].(map[string]any)["config"].(map[string]any); cfg["password_reset_params"].(map[string]any)["first_screen"] != "reset_password" ||
		cfg["has_client_secret"] != true || cfg["client_id"] != m.ClientID {
		t.Fatalf("config after PATCH: %s", r.raw)
	}
	if got := e.api("GET", "/v1/admin/sso/providers/"+pid, nil, bearer(adminAT)); !strings.Contains(string(got.raw), `"password_reset_params":{"first_screen":"reset_password"}`) {
		t.Fatalf("GET: %s", got.raw)
	}

	// The login buttons carry the reset link: a reset sign-in.
	ps := e.api("GET", "/v1/config", nil).list("sso_providers")
	if len(ps) != 1 || ps[0]["password_reset_url"] != startURL+"?reset=1" {
		t.Fatalf("sso_providers: %v", ps)
	}

	// An SSO-only account (email from the trusted IdP).
	alice := &mockoidc.MockUser{Subject: "sub-alice", Email: "alice@example.com", EmailVerified: true, PreferredUsername: "alice"}
	res := e.oidcLogin("mock", m, alice, url.Values{})
	var at string
	for _, c := range res.Cookies() {
		if c.Name == "boson_at" {
			at = c.Value
		}
	}
	ids := e.api("GET", "/v1/me/identities", nil, bearer(at))
	if l := ids.list("identities"); len(l) != 1 || l[0]["password_reset_url"] != startURL+"?reset=1" || ids.body["has_password"] != false {
		t.Fatalf("identities: %s", ids.raw)
	}
	uid := e.api("GET", "/v1/me", nil, bearer(at)).str("user", "id")

	// Forgot password: same answer as for anyone, but the email points to
	// the provider and no Boson reset token is made.
	unknown := e.api("POST", "/v1/password/forgot", map[string]string{"email": "nobody@example.com"})
	known := e.api("POST", "/v1/password/forgot", map[string]string{"email": "alice@example.com"})
	e.expect(known, 202, "")
	if string(unknown.raw) != string(known.raw) || unknown.status != known.status {
		t.Fatalf("responses differ: %s vs %s", unknown.raw, known.raw)
	}
	msg := e.mail.next(t)
	if msg.To != "alice@example.com" || msg.Subject != "Reset your password at Mock mock" || msg.Link != startURL+"?reset=1" ||
		!strings.Contains(msg.Text, "signs in with Mock mock") || strings.Contains(msg.Text, "#token=") {
		t.Fatalf("email: %+v", msg)
	}
	e.mail.none(t, 200*time.Millisecond)
	a := e.api("GET", "/v1/admin/audit?actor="+uid+"&event=password_reset_sso,password_reset_requested", nil, bearer(adminAT))
	if es := a.list("entries"); len(es) != 1 || es[0]["event"] != "password_reset_sso" ||
		es[0]["meta"].(map[string]any)["providers"].([]any)[0] != "mock" {
		t.Fatalf("audit: %s", a.raw)
	}

	// The link starts a sign-in that opens the provider's reset screen and
	// ends signed in, like any other.
	c := e.browser()
	start, body := e.get(c, e.local(msg.Link))
	authz := location(t, start, body)
	if q := authz.Query(); q.Get("first_screen") != "reset_password" || q.Get("prompt") != "login" || q.Get("client_id") != m.ClientID {
		t.Fatalf("reset authorize request: %s", authz)
	}
	plain, body := e.get(e.browser(), e.public.URL+"/v1/sso/mock/start")
	if q := location(t, plain, body).Query(); q.Has("first_screen") || q.Has("prompt") {
		t.Fatalf("ordinary sign-in got reset params: %s", plain.Header.Get("Location"))
	}
	res = e.oidcLogin("mock", m, alice, url.Values{"reset": {"1"}, "return_to": {"/settings"}})
	if res.StatusCode != 303 || res.Header.Get("Location") != "https://app.integration.test/settings" {
		t.Fatalf("reset sign-in: %d %s", res.StatusCode, res.Header.Get("Location"))
	}

	// Admins can't hand out a Boson password for it either.
	r = e.api("POST", "/v1/admin/users/"+uid+"/password-reset", nil, bearer(adminAT))
	e.expect(r, 409, "sso_account")
	if !strings.Contains(r.str("message"), "Mock mock") {
		t.Fatalf("message: %s", r.raw)
	}
	e.mail.none(t, 100*time.Millisecond)

	// An explicit reset page wins over the sign-in.
	e.expect(e.api("PATCH", "/v1/admin/sso/providers/"+pid, map[string]any{"config": map[string]any{
		"password_reset_url": "https://id.example/forgot"}}, bearer(adminAT)), 200, "")
	if ps := e.api("GET", "/v1/config", nil).list("sso_providers"); ps[0]["password_reset_url"] != "https://id.example/forgot" {
		t.Fatalf("sso_providers: %v", ps)
	}
	e.api("POST", "/v1/password/forgot", map[string]string{"email": "alice@example.com"})
	if msg := e.mail.next(t); msg.Link != "https://id.example/forgot" {
		t.Fatalf("link: %s", msg.Link)
	}
	if l := e.api("GET", "/v1/me/identities", nil, bearer(at)).list("identities"); l[0]["password_reset_url"] != "https://id.example/forgot" {
		t.Fatalf("identities: %v", l)
	}
	// null removes the keys again.
	r = e.api("PATCH", "/v1/admin/sso/providers/"+pid, map[string]any{"config": map[string]any{
		"password_reset_url": nil, "password_reset_params": nil}}, bearer(adminAT))
	if cfg := r.body["provider"].(map[string]any)["config"].(map[string]any); cfg["password_reset_url"] != nil || cfg["password_reset_params"] != nil {
		t.Fatalf("keys not removed: %s", r.raw)
	}

	// Once the provider is disabled nobody can sign in there: a Boson
	// password is the way back in, so the reset works as before.
	e.expect(e.api("PATCH", "/v1/admin/sso/providers/"+pid, map[string]any{"enabled": false}, bearer(adminAT)), 200, "")
	e.api("POST", "/v1/password/forgot", map[string]string{"email": "alice@example.com"})
	if msg := e.mail.next(t); !strings.HasPrefix(msg.Link, "https://app.integration.test/reset-password#token=") {
		t.Fatalf("disabled provider: %+v", msg)
	}
}

// Accounts with a password keep the Boson reset, also with identities.
func TestSSOPasswordResetKeepsPasswordAccounts(t *testing.T) {
	e := newEnv(t)
	adminAT := e.adminToken("ssoadmin")
	m := mockIdP(t)
	e.oidcProvider(adminAT, "mock", m, map[string]any{"trust_email": true})
	bobID := e.registerVerified("bob", "bob@example.com")
	// Rule 2 links the identity to bob's (verified) account.
	bob := &mockoidc.MockUser{Subject: "sub-bob", Email: "bob@example.com", EmailVerified: true, PreferredUsername: "bob"}
	if res := e.oidcLogin("mock", m, bob, url.Values{}); res.StatusCode != 303 {
		t.Fatalf("link: %d", res.StatusCode)
	}
	at := e.login("bob", pw).str("access_token")
	ids := e.api("GET", "/v1/me/identities", nil, bearer(at))
	if len(ids.list("identities")) != 1 || ids.body["has_password"] != true {
		t.Fatalf("identities: %s", ids.raw)
	}
	e.expect(e.api("POST", "/v1/password/forgot", map[string]string{"email": "bob@example.com"}), 202, "")
	if msg := e.mail.next(t); !strings.HasPrefix(msg.Link, "https://app.integration.test/reset-password#token=") {
		t.Fatalf("reset: %+v", msg)
	}
	e.expect(e.api("POST", "/v1/admin/users/"+bobID+"/password-reset", nil, bearer(adminAT)), 202, "")
	if msg := e.mail.next(t); !strings.HasPrefix(msg.Link, "https://app.integration.test/reset-password#token=") {
		t.Fatalf("admin reset: %+v", msg)
	}
}

// SAML has no reset sign-in: without password_reset_url the email only
// names the provider; with it, it links there.
func TestSSOPasswordResetSAML(t *testing.T) {
	e := newEnv(t)
	adminAT := e.adminToken("samladmin")
	p := e.samlProvider(adminAT, "corp", newSAMLIdP(t))
	pid := p["id"].(string)
	e.expect(e.api("PATCH", "/v1/admin/sso/providers/"+pid, map[string]any{"config": map[string]any{
		"password_reset_params": map[string]any{"first_screen": "reset_password"}}}, bearer(adminAT)), 400, "")
	if ps := e.api("GET", "/v1/config", nil).list("sso_providers"); len(ps) != 1 || ps[0]["password_reset_url"] != nil {
		t.Fatalf("sso_providers: %v", ps)
	}
	action, form := e.samlToACS("corp", url.Values{})
	res, body := e.postForm(e.browser(), e.local(action), form)
	location(t, res, body)
	name := p["display_name"].(string)

	e.expect(e.api("POST", "/v1/password/forgot", map[string]string{"email": "carol@corp.example"}), 202, "")
	msg := e.mail.next(t)
	if msg.To != "carol@corp.example" || msg.Link != "" || !strings.Contains(msg.Text, "reset your password at "+name+".") || strings.Contains(msg.Text, "http") {
		t.Fatalf("email: %+v", msg)
	}

	e.expect(e.api("PATCH", "/v1/admin/sso/providers/"+pid, map[string]any{"config": map[string]any{
		"password_reset_url": "https://idp.example.com/reset"}}, bearer(adminAT)), 200, "")
	if ps := e.api("GET", "/v1/config", nil).list("sso_providers"); ps[0]["password_reset_url"] != "https://idp.example.com/reset" {
		t.Fatalf("sso_providers: %v", ps)
	}
	e.api("POST", "/v1/password/forgot", map[string]string{"email": "carol@corp.example"})
	if msg := e.mail.next(t); msg.Link != "https://idp.example.com/reset" {
		t.Fatalf("link: %+v", msg)
	}
}
