package federation

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/boson-chat/auth/internal/apperr"
)

func TestCleanMoveData(t *testing.T) {
	d, err := CleanMoveData(json.RawMessage(`{
		"profile": {"display_name": "  Alice  ", "avatar_url": "http://insecure.example/a.png"},
		"settings": {"updated_at": 7, "values": {"boson:notifications:channels:v1": "{\"a\":1}"}},
		"servers": {"active_server_id": "gone", "servers": [
			{"id": "s1", "name": "One", "hostname": "IRC.Example.org.", "port": 6697, "tls": true,
			 "channels": ["#a", "#A", "&b"], "active_channel": "#missing"},
			{"id": "s1", "name": "dup", "hostname": "x.org", "port": 1},
			{"id": "s2", "name": "v6", "hostname": "[2001:db8::1]", "port": 6667, "channels": []}
		]},
		"networks": [
			{"name": "LAN", "hostname": "192.168.1.5", "port": 6667, "tls": false, "tls_insecure": true},
			{"name": "LAN again", "hostname": "192.168.1.5", "port": 6667}
		],
		"chat_history": ["ignored"]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if d.Profile.DisplayName != "Alice" || d.Profile.AvatarURL != "" {
		t.Fatalf("profile: %+v", d.Profile)
	}
	if d.Settings.UpdatedAt != 7 || d.Settings.Values["boson:notifications:channels:v1"] != `{"a":1}` {
		t.Fatalf("settings: %+v", d.Settings)
	}
	s := d.Servers
	if len(s.Servers) != 2 || s.ActiveServerID != "" || s.Servers[0].Hostname != "irc.example.org." ||
		strings.Join(s.Servers[0].Channels, ",") != "#a,&b" || s.Servers[0].ActiveChannel != "" || s.Servers[1].ID != "s2" {
		t.Fatalf("servers: %+v", s)
	}
	if len(d.Networks) != 1 || d.Networks[0].TLSInsecure {
		t.Fatalf("networks: %+v", d.Networks)
	}

	for _, empty := range []string{"", "null", "  "} {
		if d, err := CleanMoveData(json.RawMessage(empty)); err != nil || d.Servers != nil || d.Settings != nil {
			t.Fatalf("%q: %v %+v", empty, err, d)
		}
	}

	many := func(n int, item string) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = fmt.Sprintf(item, i)
		}
		return strings.Join(parts, ",")
	}
	for name, c := range map[string]struct{ raw, field string }{
		"not an object":   {`[1]`, "data"},
		"too big":         {`{"profile":{"display_name":"` + strings.Repeat("x", MaxMoveDataBytes) + `"}}`, "data"},
		"setting key":     {`{"settings":{"values":{"boson:theme":"{}"}}}`, "data.settings.values"},
		"setting json":    {`{"settings":{"values":{"boson:privacy:v1":"{nope"}}}`, "data.settings.values.boson:privacy:v1"},
		"setting count":   {`{"settings":{"values":{` + many(33, `"boson:k%d:v1":"1"`) + `}}}`, "data.settings.values"},
		"negative time":   {`{"settings":{"updated_at":-1,"values":{}}}`, "data.settings.updated_at"},
		"server id":       {`{"servers":{"servers":[{"id":"a b","hostname":"x.org","port":1}]}}`, "data.servers.servers[0].id"},
		"server name":     {`{"servers":{"servers":[{"id":"a","name":"` + strings.Repeat("n", 101) + `","hostname":"x.org","port":1}]}}`, "data.servers.servers[0].name"},
		"server host":     {`{"servers":{"servers":[{"id":"a","hostname":"-x.org","port":1}]}}`, "data.servers.servers[0].hostname"},
		"server port":     {`{"servers":{"servers":[{"id":"a","hostname":"x.org","port":70000}]}}`, "data.servers.servers[0].port"},
		"channel":         {`{"servers":{"servers":[{"id":"a","hostname":"x.org","port":1,"channels":["lobby"]}]}}`, "data.servers.servers[0].channels"},
		"channel space":   {`{"servers":{"servers":[{"id":"a","hostname":"x.org","port":1,"channels":["#a b"]}]}}`, "data.servers.servers[0].channels"},
		"channel order":   {`{"servers":{"servers":[{"id":"a","hostname":"x.org","port":1,"channel_order":["a,b"]}]}}`, "data.servers.servers[0].channel_order"},
		"servers count":   {`{"servers":{"servers":[` + many(201, `{"id":"s%d","hostname":"x.org","port":1}`) + `]}}`, "data.servers.servers"},
		"network name":    {`{"networks":[{"name":"a\nb","hostname":"x.org","port":1}]}`, "data.networks[0].name"},
		"network host":    {`{"networks":[{"name":"a","hostname":"","port":1}]}`, "data.networks[0].hostname"},
		"network port":    {`{"networks":[{"name":"a","hostname":"x.org","port":0}]}`, "data.networks[0].port"},
		"networks count":  {`{"networks":[` + many(101, `{"name":"n","hostname":"h%d.org","port":1}`) + `]}`, "data.networks"},
		"channels count":  {`{"servers":{"servers":[{"id":"a","hostname":"x.org","port":1,"channels":[` + many(501, `"#c%d"`) + `]}]}}`, "data.servers.servers[0].channels"},
		"order count":     {`{"servers":{"servers":[{"id":"a","hostname":"x.org","port":1,"channel_order":[` + many(501, `"#c%d"`) + `]}]}}`, "data.servers.servers[0].channel_order"},
		"label too long":  {`{"servers":{"servers":[{"id":"` + strings.Repeat("i", 129) + `","hostname":"x.org","port":1}]}}`, "data.servers.servers[0].id"},
		"host label long": {`{"networks":[{"name":"a","hostname":"` + strings.Repeat("h", 64) + `.org","port":1}]}`, "data.networks[0].hostname"},
	} {
		_, err := CleanMoveData(json.RawMessage(c.raw))
		e, ok := apperr.As(err)
		if !ok || e.Code != "invalid_request" || e.Field != c.field {
			t.Errorf("%s: %v (field %q)", name, err, func() string {
				if ok {
					return e.Field
				}
				return ""
			}())
		}
	}
}

func TestValidHostAndChannel(t *testing.T) {
	for _, h := range []string{"irc.example.org", "localhost", "10.0.0.1", "::1", "[::1]", "a_b.example"} {
		if !validHost(h) {
			t.Errorf("%q refused", h)
		}
	}
	for _, h := range []string{"", "a..b", "a b", strings.Repeat("a.", 130), "-a.org"} {
		if validHost(h) {
			t.Errorf("%q accepted", h)
		}
	}
	for _, c := range []string{"#a", "&local", "+x", "!12345x", "#ünï"} {
		if !validChannel(c) {
			t.Errorf("%q refused", c)
		}
	}
	for _, c := range []string{"", "a", "#a,b", "#a\x07", "#" + strings.Repeat("x", 200), "#\xff"} {
		if validChannel(c) {
			t.Errorf("%q accepted", c)
		}
	}
	if truncate("abcdef", 3) != "abc…" || truncate("ab", 3) != "ab" {
		t.Fatal("truncate")
	}
}

func TestCleanDomainAndOldAccount(t *testing.T) {
	for in, want := range map[string]string{"Boson.Chat": "boson.chat", "https://boson.chat/": "boson.chat", " ircforever.org. ": "ircforever.org"} {
		if got, err := cleanDomain("to", in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"", "not a domain", "localhost", "https://"} {
		if _, err := cleanDomain("to", in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
	for _, v := range []string{"keep", "pointer", "delete"} {
		if !ValidOldAccount(v) {
			t.Error(v)
		}
	}
	if ValidOldAccount("") || ValidOldAccount("later") {
		t.Fatal("bad old_account accepted")
	}
}

func TestCheckMoves(t *testing.T) {
	r := newRemote(nil, false, nil)
	ok := &MovesInfo{Version: 1, Inbox: "https://auth.example.org/v1/federation/moves/inbox", MoveEndpoint: "https://auth.example.org/v1/federation/moves"}
	if err := r.checkMoves("https://auth.example.org", ok); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []*MovesInfo{
		{Inbox: "https://evil.example.org/inbox"},
		{Inbox: "http://auth.example.org/inbox"},
		{MoveEndpoint: "https://auth.example.org:8443/x"},
	} {
		if err := r.checkMoves("https://auth.example.org", bad); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}
