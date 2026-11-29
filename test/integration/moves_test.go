package integration

import (
	"encoding/json"
	nethttp "net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/boson-chat/auth/config"
	idgen "github.com/boson-chat/auth/internal/ids"
	"github.com/golang-jwt/jwt/v5"
)

// moveFed is an old server (home.test, A) and a new server (remote.test,
// B) that both reach each other over the fake net: the account moves from
// home to remote.
type moveFed struct {
	*fed
	homeTime *clock
}

func newMoveFed(t *testing.T, homeMutate, remoteMutate func(*config.Config)) *moveFed {
	t.Helper()
	f := &moveFed{fed: &fed{t: t, net: newFakeNet(t), dir: &fakeDirectory{verified: map[string]bool{}}, remoteTime: &clock{}},
		homeTime: &clock{}}
	f.files = &fakeFiles{token: randHex(16)}
	filesSrv := httptest.NewServer(f.files)
	t.Cleanup(filesSrv.Close)

	ho := f.homeTime.options()
	ho.FederationHTTPClient = f.net.client
	f.home = newEnvOpts(t, ho, func(c *config.Config) {
		c.TokenConfig.Issuer = homeIssuer
		c.HTTPConfig.PublicURL = homeIssuer
		c.FederationConfig.Domain = "home.test"
		c.FederationConfig.Mode = config.FederationOpen
		c.FederationConfig.DirectoryURL = "https://directory.test"
		c.FederationConfig.Allow, c.FederationConfig.Block = "", ""
		c.FederationConfig.MovesIn, c.FederationConfig.MovesOut = true, true
		c.FederationConfig.MoveBurst, c.FederationConfig.MovePerMinute = 1000, 1000
		if homeMutate != nil {
			homeMutate(c)
		}
	})
	ro := f.remoteTime.options()
	ro.FederationHTTPClient = f.net.client
	f.remote = newEnvOpts(t, ro, func(c *config.Config) {
		c.TokenConfig.Issuer = remoteIssuer
		c.HTTPConfig.PublicURL = remoteIssuer
		c.FederationConfig.Domain = "remote.test"
		c.FederationConfig.Mode = config.FederationDirectory
		c.FederationConfig.DirectoryURL = "https://directory.test"
		c.FederationConfig.Allow, c.FederationConfig.Block = "", ""
		c.FederationConfig.MovesIn, c.FederationConfig.MovesOut = true, true
		c.FederationConfig.MoveBurst, c.FederationConfig.MovePerMinute = 1000, 1000
		c.FilesInternalConfig = config.FilesInternalConfig{URL: filesSrv.URL, Token: f.files.token}
		if remoteMutate != nil {
			remoteMutate(c)
		}
	})
	f.net.handle("auth.home.test", f.home.app.Public)
	f.net.handle("auth.remote.test", f.remote.app.Public)
	f.net.handle("directory.test", f.dir)
	wellknown := func(e *env, issuer, irc string) nethttp.Handler {
		return nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
			if r.URL.Path != "/.well-known/boson.json" {
				nethttp.NotFound(w, r)
				return
			}
			md := e.api("GET", "/.well-known/boson-federation.json", nil)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"version": 1, "irc": map[string]any{"host": irc, "port": 6697, "tls": true},
				"auth": map[string]any{"url": issuer}, "federation": md.body})
		})
	}
	f.net.handle("home.test", wellknown(f.home, homeIssuer, "irc.home.test"))
	f.net.handle("remote.test", wellknown(f.remote, remoteIssuer, "irc.remote.test"))
	f.dir.set("home.test", true)
	f.dir.set("remote.test", true)
	return f
}

// remoteUser registers and signs in a local user on the new server.
func (f *moveFed) remoteUser(username string) string {
	f.t.Helper()
	f.remote.registerVerified(username, username+"@remote.example")
	r := f.remote.login(username, pw)
	f.remote.expect(r, 200, "")
	return r.str("access_token")
}

// request asks the new server for a move from home.test: (id, ticket).
func (f *moveFed) request(remoteTok string) (string, string) {
	f.t.Helper()
	r := f.remote.api("POST", "/v1/federation/move-requests", map[string]string{"from": "home.test"}, bearer(remoteTok))
	f.remote.expect(r, 201, "")
	return r.str("move", "id"), r.str("ticket")
}

func moveData() map[string]any {
	return map[string]any{
		"profile": map[string]any{"display_name": "Alice Moved", "avatar_url": "https://cdn.home.test/a.png"},
		"settings": map[string]any{"updated_at": 5, "values": map[string]string{
			"boson:notifications:v1": `{"sound":false}`, "boson:privacy:v1": `{"typing":false}`,
		}},
		"servers": map[string]any{"active_server_id": "s1", "servers": []map[string]any{{
			"id": "s1", "name": "Home", "hostname": "IRC.home.test", "port": 6697, "tls": true,
			"channels": []string{"#lobby", "#dev", "#Lobby"}, "active_channel": "#dev", "channel_order": []string{"#dev", "#lobby"},
			"bouncer": map[string]any{"route": true}, // not part of a move: dropped
		}}},
		"networks": []map[string]any{{"name": "Friend", "hostname": "irc.friend.test", "port": 6697, "tls": true}},
		"history":  []string{"never moves"},
	}
}

// signBundle signs a move bundle with the home's key, for bundles the home
// itself would never send.
func (f *moveFed) signBundle(header map[string]any, claims jwt.MapClaims) string {
	f.t.Helper()
	h := map[string]any{"typ": "boson-move+jwt"}
	for k, v := range header {
		h[k] = v
	}
	return f.signAsHome(h, claims)
}

func (f *moveFed) bundleClaims(sub, kind, ticket string) jwt.MapClaims {
	now := f.homeTime.now()
	move := map[string]any{"version": 1, "kind": kind, "data": map[string]any{"profile": map[string]any{"display_name": "Crafted"}}}
	if ticket != "" {
		move["ticket"] = ticket
	}
	return jwt.MapClaims{
		"iss": homeIssuer, "sub": sub, "aud": remoteIssuer, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"jti": idgen.New(idgen.TokenID), "boson_domain": "home.test", "preferred_username": "alice", "name": "Alice", "move": move,
	}
}

func TestAccountMoveFullFlow(t *testing.T) {
	f := newMoveFed(t, nil, nil)

	// Both servers publish the moves block.
	md := f.remote.api("GET", "/.well-known/boson-federation.json", nil)
	f.remote.expect(md, 200, "")
	if md.body["moves"].(map[string]any)["in"] != true || md.str("moves", "inbox") != remoteIssuer+"/v1/federation/moves/inbox" ||
		md.str("moves", "requests_endpoint") != remoteIssuer+"/v1/federation/move-requests" ||
		md.str("moves", "move_endpoint") != remoteIssuer+"/v1/federation/moves" {
		t.Fatalf("metadata: %s", md.raw)
	}

	homeTok := f.homeUser("alice")
	bobTok := f.remoteUser("bob")

	// New server: the request and its one-time ticket.
	r := f.remote.api("POST", "/v1/federation/move-requests", map[string]string{"from": "https://Home.Test/"}, bearer(bobTok))
	f.remote.expect(r, 201, "")
	id, ticket := r.str("move", "id"), r.str("ticket")
	if !strings.HasPrefix(id, "mvi_") || !strings.HasPrefix(ticket, "bmt_") || r.str("move", "status") != "pending" ||
		r.str("move", "from") != "home.test" || r.str("audience") != remoteIssuer || r.str("source", "issuer") != homeIssuer ||
		r.str("source", "move_endpoint") != homeIssuer+"/v1/federation/moves" || r.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("request: %s", r.raw)
	}
	// Someone else's request isn't theirs to read.
	carolTok := f.remoteUser("carol")
	f.remote.expect(f.remote.api("GET", "/v1/federation/move-requests/"+id, nil, bearer(carolTok)), 404, "not_found")

	// Old server: consent → the signed bundle goes to the new server.
	mv := f.home.api("POST", "/v1/federation/moves", map[string]any{"to": "remote.test", "ticket": ticket, "data": moveData()}, bearer(homeTok))
	f.home.expect(mv, 200, "")
	if mv.str("moved", "moved_to") != "bob@remote.test" || mv.str("moved", "old_account") != "pointer" ||
		mv.str("moved", "domain") != "remote.test" || mv.str("moved", "issuer") != remoteIssuer || mv.body["moved"].(map[string]any)["delete_after"] != nil {
		t.Fatalf("move: %s", mv.raw)
	}

	// New server: the import is complete, validated and cleaned.
	g := f.remote.api("GET", "/v1/federation/move-requests/"+id, nil, bearer(bobTok))
	f.remote.expect(g, 200, "")
	if g.str("status") != "completed" || g.str("identity") != "alice@home.test" || g.str("kind") != "transfer" {
		t.Fatalf("import: %s", g.raw)
	}
	data, _ := json.Marshal(g.body["data"])
	want := `{"profile":{"display_name":"Alice Moved","avatar_url":"https://cdn.home.test/a.png"},` +
		`"settings":{"updated_at":5,"values":{"boson:notifications:v1":"{\"sound\":false}","boson:privacy:v1":"{\"typing\":false}"}},` +
		`"servers":{"servers":[{"id":"s1","name":"Home","hostname":"irc.home.test","port":6697,"tls":true,"channels":["#lobby","#dev"],` +
		`"active_channel":"#dev","channel_order":["#dev","#lobby"]}],"active_server_id":"s1"},` +
		`"networks":[{"name":"Friend","hostname":"irc.friend.test","port":6697,"tls":true}]}`
	var wantV any
	_ = json.Unmarshal([]byte(want), &wantV)
	if w, _ := json.Marshal(wantV); string(data) != string(w) {
		t.Fatalf("data:\n%s\nwant\n%s", data, want)
	}
	me := f.remote.api("GET", "/v1/me", nil, bearer(bobTok))
	if me.str("user", "display_name") != "Alice Moved" || me.str("moved_from") != "alice@home.test" || me.body["moved"] != nil {
		t.Fatalf("new me: %s", me.raw)
	}

	// Old server: the pointer.
	hm := f.home.api("GET", "/v1/me", nil, bearer(homeTok))
	if hm.str("moved", "moved_to") != "bob@remote.test" || hm.body["moved_from"] != nil {
		t.Fatalf("old me: %s", hm.raw)
	}
	idn := f.home.api("GET", "/v1/users/alice/identity", nil)
	f.home.expect(idn, 200, "")
	if idn.str("moved_to") != "bob@remote.test" || idn.body["federated"] != false {
		t.Fatalf("identity: %s", idn.raw)
	}
	if other := f.home.api("GET", "/v1/users/nobody/identity", nil); other.body["moved_to"] != nil {
		t.Fatalf("unknown identity: %s", other.raw)
	}
	// Pointer only: read-only profile, no sign-ins elsewhere, no second move.
	f.home.expect(f.home.api("PATCH", "/v1/me", map[string]string{"display_name": "x"}, bearer(homeTok)), 403, "account_moved")
	f.home.expect(f.home.api("POST", "/v1/federation/assertions", map[string]string{"audience": remoteIssuer}, bearer(homeTok)), 403, "account_moved")
	_, t2 := f.request(bobTok)
	f.home.expect(f.home.api("POST", "/v1/federation/moves", map[string]any{"to": "remote.test", "ticket": t2}, bearer(homeTok)), 409, "already_moved")

	// The ticket was single use.
	f.remote.expect(f.remote.api("POST", "/v1/federation/moves/inbox",
		map[string]string{"bundle": f.signBundle(nil, f.bundleClaims("usr_x", "transfer", ticket))}), 401, "bad_ticket")

	// Changing the choice: keep (sign-ins work again), delete (in 30 days), undo.
	k := f.home.api("PATCH", "/v1/me/move", map[string]string{"old_account": "keep"}, bearer(homeTok))
	f.home.expect(k, 200, "")
	if k.str("moved", "old_account") != "keep" {
		t.Fatalf("keep: %s", k.raw)
	}
	f.home.expect(f.home.api("POST", "/v1/federation/assertions", map[string]string{"audience": remoteIssuer}, bearer(homeTok)), 200, "")
	d := f.home.api("PATCH", "/v1/me/move", map[string]string{"old_account": "delete"}, bearer(homeTok))
	f.home.expect(d, 200, "")
	if at, err := time.Parse(time.RFC3339, d.str("moved", "delete_after")); err != nil || at.Before(time.Now().Add(29*24*time.Hour)) {
		t.Fatalf("delete: %s", d.raw)
	}
	f.home.expect(f.home.api("PATCH", "/v1/me/move", map[string]string{"old_account": "later"}, bearer(homeTok)), 400, "invalid_request")
	f.home.expect(f.home.api("DELETE", "/v1/me/move", nil, bearer(homeTok)), 204, "")
	if g := f.home.api("GET", "/v1/me/move", nil, bearer(homeTok)); g.body["moved"] != nil {
		t.Fatalf("after undo: %s", g.raw)
	}
	f.home.expect(f.home.api("DELETE", "/v1/me/move", nil, bearer(homeTok)), 404, "not_moved")
	f.home.expect(f.home.api("PATCH", "/v1/me", map[string]string{"display_name": "Alice again"}, bearer(homeTok)), 200, "")
}

func TestAccountMoveRefusals(t *testing.T) {
	f := newMoveFed(t, nil, nil)
	homeTok := f.homeUser("alice")
	bobTok := f.remoteUser("bob")
	move := func(ticket string, extra map[string]any) resp {
		body := map[string]any{"to": "remote.test", "ticket": ticket}
		for k, v := range extra {
			body[k] = v
		}
		return f.home.api("POST", "/v1/federation/moves", body, bearer(homeTok))
	}

	// Request side.
	f.remote.expect(f.remote.api("POST", "/v1/federation/move-requests", map[string]string{"from": "not a domain"}, bearer(bobTok)), 400, "invalid_request")
	f.remote.expect(f.remote.api("POST", "/v1/federation/move-requests", map[string]string{"from": "remote.test"}, bearer(bobTok)), 400, "invalid_request")
	f.remote.expect(f.remote.api("POST", "/v1/federation/move-requests", map[string]string{"from": "nowhere.test"}, bearer(bobTok)), 502, "discovery_failed")
	// A federated account here can't take a move.
	lr := f.login(f.assertion(homeTok, remoteIssuer))
	f.remote.expect(lr, 200, "")
	f.remote.expect(f.remote.api("POST", "/v1/federation/move-requests", map[string]string{"from": "home.test"}, bearer(lr.str("access_token"))), 403, "federated_account")
	// The new server only takes moves from servers it trusts (directory mode).
	f.net.handle("unlisted.test", nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		md := f.home.api("GET", "/.well-known/boson-federation.json", nil)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"version": 1, "federation": md.body})
	}))
	f.remote.expect(f.remote.api("POST", "/v1/federation/move-requests", map[string]string{"from": "unlisted.test"}, bearer(bobTok)), 403, "domain_not_trusted")
	f.remote.expect(f.remote.api("POST", "/v1/federation/move-requests", map[string]string{"from": "home.test"}), 401, "unauthenticated")

	// Data is validated before anything is sent.
	_, ticket := f.request(bobTok)
	bad := move(ticket, map[string]any{"data": map[string]any{"servers": map[string]any{"servers": []map[string]any{{"id": "s1", "hostname": "bad host", "port": 6697}}}}})
	f.home.expect(bad, 400, "invalid_request")
	if bad.str("field") != "data.servers.servers[0].hostname" {
		t.Fatalf("field: %s", bad.raw)
	}
	f.home.expect(move(ticket, map[string]any{"data": map[string]any{"settings": map[string]any{"values": map[string]string{"evil": "1"}}}}), 400, "invalid_request")
	f.home.expect(move(ticket, map[string]any{"old_account": "burn"}), 400, "invalid_request")
	f.home.expect(move("nope", nil), 400, "invalid_request")
	f.home.expect(f.home.api("POST", "/v1/federation/moves", map[string]any{"to": "home.test", "ticket": ticket}, bearer(homeTok)), 400, "invalid_request")

	// A ticket the new server never issued: the new server refuses, the old
	// one says so and doesn't mark the account.
	r := move("bmt_unknown", nil)
	f.home.expect(r, 502, "move_refused")
	if !strings.Contains(r.str("message"), "remote.test refused the move") {
		t.Fatalf("message: %s", r.raw)
	}
	if hm := f.home.api("GET", "/v1/me/move", nil, bearer(homeTok)); hm.body["moved"] != nil {
		t.Fatalf("marked after a refusal: %s", hm.raw)
	}
	// An expired request.
	f.remoteTime.advance(16 * time.Minute)
	f.home.expect(move(ticket, nil), 502, "move_refused")
	f.remoteTime.advance(-16 * time.Minute)

	// The old server only sends to servers it trusts: allowlist without remote.test.
	_, ticket = f.request(bobTok)
	adm := f.home.adminToken("hadmin")
	f.home.expect(f.home.api("PATCH", "/v1/admin/federation", map[string]any{"mode": "allowlist", "allow": []string{"other.test"}}, bearer(adm)), 200, "")
	f.home.expect(move(ticket, nil), 403, "domain_not_trusted")
	f.home.expect(f.home.api("PATCH", "/v1/admin/federation", map[string]any{"mode": "open", "block": []string{"remote.test"}}, bearer(adm)), 200, "")
	f.home.expect(move(ticket, nil), 403, "domain_blocked")
	s := f.home.api("PATCH", "/v1/admin/federation", map[string]any{"block": []string{}, "moves_out": false}, bearer(adm))
	f.home.expect(s, 200, "")
	if s.body["moves_out"] != false || s.str("sources", "moves_out") != "database" {
		t.Fatalf("settings: %s", s.raw)
	}
	f.home.expect(move(ticket, nil), 403, "moves_off")
	f.home.expect(f.home.api("POST", "/v1/federation/moves/export", map[string]any{"to": "remote.test"}, bearer(homeTok)), 403, "moves_off")
	f.home.expect(f.home.api("PATCH", "/v1/admin/federation", map[string]any{"moves_out": nil}, bearer(adm)), 200, "")

	// The new server turns moves in off: requests, and the old server's
	// sends (it reads the new metadata), are refused.
	radm := f.remote.adminToken("radmin")
	f.remote.expect(f.remote.api("PATCH", "/v1/admin/federation", map[string]any{"moves_in": false}, bearer(radm)), 200, "")
	if md := f.remote.api("GET", "/.well-known/boson-federation.json", nil); md.body["moves"].(map[string]any)["in"] != false {
		t.Fatalf("metadata: %s", md.raw)
	}
	f.remote.expect(f.remote.api("POST", "/v1/federation/move-requests", map[string]string{"from": "home.test"}, bearer(bobTok)), 403, "moves_off")
	f.home.expect(move(ticket, nil), 403, "moves_off")
	f.remote.expect(f.remote.api("POST", "/v1/federation/moves/inbox", map[string]string{"bundle": "x"}), 403, "moves_off")
	f.remote.expect(f.remote.api("PATCH", "/v1/admin/federation", map[string]any{"moves_in": true}, bearer(radm)), 200, "")

	// Crafted bundles at the inbox.
	inbox := func(b string) resp {
		return f.remote.api("POST", "/v1/federation/moves/inbox", map[string]string{"bundle": b})
	}
	_, ticket = f.request(bobTok)
	f.remote.expect(inbox("not a jwt"), 401, "bad_bundle")
	f.remote.expect(inbox(f.signAsHome(nil, f.bundleClaims("usr_1", "transfer", ticket))), 401, "bad_bundle") // typ boson-fed+jwt
	c := f.bundleClaims("usr_1", "transfer", ticket)
	c["aud"] = "https://auth.other.test"
	f.remote.expect(inbox(f.signBundle(nil, c)), 401, "bad_bundle")
	c = f.bundleClaims("usr_1", "transfer", ticket)
	c["exp"] = f.homeTime.now().Add(time.Hour).Unix()
	f.remote.expect(inbox(f.signBundle(nil, c)), 401, "bad_bundle")
	f.remote.expect(inbox(f.signBundle(nil, f.bundleClaims("usr_1", "file", ""))), 401, "bad_bundle")
	f.remote.expect(inbox(f.signBundle(nil, f.bundleClaims("usr_1", "transfer", "nope"))), 401, "bad_ticket")
	c = f.bundleClaims("usr_1", "transfer", ticket)
	c["move"].(map[string]any)["data"] = map[string]any{"networks": []map[string]any{{"name": "x", "hostname": "x.test", "port": 0}}}
	f.remote.expect(inbox(f.signBundle(nil, c)), 401, "bad_bundle")
	// A good one goes in once; the same bundle again is a replay.
	good := f.signBundle(nil, f.bundleClaims("usr_1", "transfer", ticket))
	f.remote.expect(inbox(good), 200, "")
	f.remote.expect(inbox(good), 401, "replayed")

	// Open requests are bounded per user.
	daveTok := f.remoteUser("dave")
	for range 5 {
		f.request(daveTok)
	}
	f.remote.expect(f.remote.api("POST", "/v1/federation/move-requests", map[string]string{"from": "home.test"}, bearer(daveTok)), 429, "too_many_move_requests")
}

func TestAccountMoveFile(t *testing.T) {
	// The servers don't trust each other: the new one only takes allowlisted
	// homes, home.test isn't one, and there is no directory listing.
	f := newMoveFed(t, nil, func(c *config.Config) {
		c.FederationConfig.Mode = config.FederationAllowlist
		c.FederationConfig.Allow = "other.test"
	})
	f.dir.set("home.test", false)
	homeTok := f.homeUser("alice")
	bobTok := f.remoteUser("bob")

	ex := f.home.api("POST", "/v1/federation/moves/export", map[string]any{"to": "remote.test", "data": moveData()}, bearer(homeTok))
	f.home.expect(ex, 200, "")
	exp, err := time.Parse(time.RFC3339, ex.str("expires_at"))
	if err != nil || exp.Before(time.Now().Add(23*time.Hour)) || exp.After(time.Now().Add(25*time.Hour)) ||
		ex.str("format") != "boson-move" || ex.body["version"] != float64(1) || ex.str("from") != "alice@home.test" ||
		ex.str("to") != "remote.test" || ex.str("audience") != remoteIssuer || ex.str("bundle") == "" {
		t.Fatalf("export: %s", ex.raw)
	}
	bundle := ex.str("bundle")
	// Exporting doesn't mark the account.
	if hm := f.home.api("GET", "/v1/me/move", nil, bearer(homeTok)); hm.body["moved"] != nil {
		t.Fatalf("marked by an export: %s", hm.raw)
	}
	// A file isn't a server-to-server move.
	f.remote.expect(f.remote.api("POST", "/v1/federation/moves/inbox", map[string]string{"bundle": bundle}), 401, "bad_bundle")

	im := f.remote.api("POST", "/v1/federation/moves/import", map[string]string{"bundle": bundle}, bearer(bobTok))
	f.remote.expect(im, 200, "")
	if im.str("status") != "completed" || im.str("kind") != "file" || im.str("identity") != "alice@home.test" ||
		im.str("data", "profile", "display_name") != "Alice Moved" || im.body["expires_at"] != nil {
		t.Fatalf("import: %s", im.raw)
	}
	if me := f.remote.api("GET", "/v1/me", nil, bearer(bobTok)); me.str("user", "display_name") != "Alice Moved" || me.str("moved_from") != "alice@home.test" {
		t.Fatalf("me: %s", me.raw)
	}
	// Single use.
	f.remote.expect(f.remote.api("POST", "/v1/federation/moves/import", map[string]string{"bundle": bundle}, bearer(bobTok)), 401, "replayed")
	// A blocked home is refused even for files.
	radm := f.remote.adminToken("radmin")
	f.remote.expect(f.remote.api("PATCH", "/v1/admin/federation", map[string]any{"block": []string{"home.test"}}, bearer(radm)), 200, "")
	ex = f.home.api("POST", "/v1/federation/moves/export", map[string]any{"to": "remote.test"}, bearer(homeTok))
	f.home.expect(ex, 200, "")
	f.remote.expect(f.remote.api("POST", "/v1/federation/moves/import", map[string]string{"bundle": ex.str("bundle")}, bearer(bobTok)), 403, "domain_blocked")
	// Expired files.
	f.remote.expect(f.remote.api("PATCH", "/v1/admin/federation", map[string]any{"block": nil}, bearer(radm)), 200, "")
	ex = f.home.api("POST", "/v1/federation/moves/export", map[string]any{"to": "remote.test"}, bearer(homeTok))
	f.remoteTime.advance(25 * time.Hour)
	lr := f.remote.login("bob", pw)
	f.remote.expect(lr, 200, "")
	f.remote.expect(f.remote.api("POST", "/v1/federation/moves/import", map[string]string{"bundle": ex.str("bundle")}, bearer(lr.str("access_token"))), 401, "bad_bundle")
	f.remote.expect(f.remote.api("POST", "/v1/federation/moves/import", map[string]string{"bundle": "x"}), 401, "unauthenticated")
}

func TestMovedAccountDeletedLater(t *testing.T) {
	f := newMoveFed(t, nil, nil)
	homeTok := f.homeUser("alice")
	bobTok := f.remoteUser("bob")
	id, ticket := f.request(bobTok)
	f.home.expect(f.home.api("POST", "/v1/federation/moves", map[string]any{"to": "remote.test", "ticket": ticket, "old_account": "delete"},
		bearer(homeTok)), 200, "")
	ctx := t.Context()
	// Not yet.
	if err := f.home.app.Federation.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	f.home.expect(f.home.login("alice", pw), 200, "")
	f.homeTime.advance(31 * 24 * time.Hour)
	if err := f.home.app.Federation.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	f.home.expect(f.home.login("alice", pw), 401, "invalid_credentials")
	// IRC hears about it through the removed-accounts feed.
	rm := f.home.do(f.home.internal, "GET", "/internal/v1/irc/accounts/removed", nil, header("X-Internal-Token", f.home.cfg.InternalConfig.APIToken))
	f.home.expect(rm, 200, "")
	if !strings.Contains(string(rm.raw), `"alice"`) || !strings.Contains(string(rm.raw), `"deleted"`) {
		t.Fatalf("removed feed: %s", rm.raw)
	}
	// The new server keeps what it received.
	if g := f.remote.api("GET", "/v1/federation/move-requests/"+id, nil, bearer(bobTok)); g.str("status") != "completed" {
		t.Fatalf("import: %s", g.raw)
	}
}
