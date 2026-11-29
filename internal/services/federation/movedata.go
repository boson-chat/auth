package federation

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/boson-chat/auth/internal/apperr"
	"github.com/boson-chat/auth/internal/textutil"
)

// MoveData is what an account move carries (docs/federation.md#bundle):
// the profile, the app's synced settings, the saved servers (with their
// channels) and the networks the user added by hand. Never chat history,
// passwords, keys or secrets. Auth on the old server doesn't keep these
// (the Boson API and the app do), so the user's app on the old server
// gathers them; auth validates them, signs them into the bundle and the new
// server validates them again. Unknown fields are dropped.
type MoveData struct {
	Profile  MoveProfile   `json:"profile"`
	Settings *MoveSettings `json:"settings,omitempty"`
	Servers  *MoveServers  `json:"servers,omitempty"`
	Networks []MoveNetwork `json:"networks,omitempty"`
}

// MoveProfile is the public profile.
type MoveProfile struct {
	DisplayName string `json:"display_name,omitempty"`
	// AvatarURL is the old server's https URL of the profile image; the
	// app on the new server copies the image from there.
	AvatarURL string `json:"avatar_url,omitempty"`
}

// MoveSettings are the app's synced preferences (notifications, privacy,
// link previews, how conversations read): each store's saved JSON under its
// key, as the app's settings sync keeps them.
type MoveSettings struct {
	UpdatedAt int64             `json:"updated_at"`
	Values    map[string]string `json:"values"`
}

// MoveServers is the saved server list.
type MoveServers struct {
	Servers        []MoveServer `json:"servers"`
	ActiveServerID string       `json:"active_server_id,omitempty"`
}

// MoveServer is one saved server and the channels joined there.
type MoveServer struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Hostname      string   `json:"hostname"`
	Port          int      `json:"port"`
	TLS           bool     `json:"tls"`
	Channels      []string `json:"channels"`
	ActiveChannel string   `json:"active_channel,omitempty"`
	ChannelOrder  []string `json:"channel_order,omitempty"`
}

// MoveNetwork is a network the user added by hand (not in a directory).
type MoveNetwork struct {
	Name        string `json:"name"`
	Hostname    string `json:"hostname"`
	Port        int    `json:"port"`
	TLS         bool   `json:"tls"`
	TLSInsecure bool   `json:"tls_insecure,omitempty"`
}

// Bundle content limits.
const (
	MaxMoveDataBytes     = 256 << 10
	maxMoveServers       = 200
	maxMoveChannels      = 500
	maxMoveNetworks      = 100
	maxMoveSettingKeys   = 32
	maxMoveSettingBytes  = 32 << 10
	maxMoveChannelLen    = 200
	maxMoveServerIDLen   = 128
	maxMoveServerNameLen = 100
)

// settingKey: the app's storage keys, e.g. boson:notifications:channels:v1.
var settingKey = regexp.MustCompile(`^boson:[a-z0-9-]+(:[a-z0-9-]+)*:v[0-9]{1,3}$`)

// hostLabel: one DNS label.
var hostLabel = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)

func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if a, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil && a.IsValid() {
		return true
	}
	for _, l := range strings.Split(strings.TrimSuffix(h, "."), ".") {
		if !hostLabel.MatchString(l) {
			return false
		}
	}
	return true
}

func validChannel(c string) bool {
	if c == "" || len(c) > maxMoveChannelLen || !strings.ContainsRune("#&+!", rune(c[0])) || !utf8.ValidString(c) {
		return false
	}
	for _, r := range c {
		if r <= ' ' || r == ',' || r == 0x7f || r == 0x07 {
			return false
		}
	}
	return true
}

// cleanLabel trims s and checks it is storable text of at most max runes.
func cleanLabel(s string, max int) (string, bool) {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > max || !textutil.Storable(s) || strings.ContainsAny(s, "\r\n\t") {
		return "", false
	}
	return s, true
}

func dataField(path, msg string) error { return apperr.InvalidField("data."+path, msg) }

// CleanMoveData decodes and validates a bundle's content. Out-of-range or
// malformed values are refused (400 invalid_request with the field), a
// display name or avatar that can't be used is dropped.
func CleanMoveData(raw json.RawMessage) (*MoveData, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return &MoveData{}, nil
	}
	if len(raw) > MaxMoveDataBytes {
		return nil, apperr.InvalidField("data", fmt.Sprintf("must be at most %d KB", MaxMoveDataBytes>>10))
	}
	var in MoveData
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, apperr.InvalidField("data", "must be an object with profile, settings, servers and networks")
	}
	out := &MoveData{Profile: MoveProfile{
		DisplayName: cleanName(in.Profile.DisplayName),
		AvatarURL:   cleanPicture(in.Profile.AvatarURL),
	}}

	if s := in.Settings; s != nil {
		if len(s.Values) > maxMoveSettingKeys {
			return nil, dataField("settings.values", fmt.Sprintf("may have at most %d entries", maxMoveSettingKeys))
		}
		if s.UpdatedAt < 0 {
			return nil, dataField("settings.updated_at", "must not be negative")
		}
		vals := make(map[string]string, len(s.Values))
		for k, v := range s.Values {
			if !settingKey.MatchString(k) {
				return nil, dataField("settings.values", fmt.Sprintf("has a key that isn't an app setting: %q", truncate(k, 64)))
			}
			if len(v) > maxMoveSettingBytes || !json.Valid([]byte(v)) {
				return nil, dataField("settings.values."+k, fmt.Sprintf("must be JSON of at most %d KB", maxMoveSettingBytes>>10))
			}
			vals[k] = v
		}
		out.Settings = &MoveSettings{UpdatedAt: s.UpdatedAt, Values: vals}
	}

	if sv := in.Servers; sv != nil {
		if len(sv.Servers) > maxMoveServers {
			return nil, dataField("servers.servers", fmt.Sprintf("may have at most %d entries", maxMoveServers))
		}
		res := &MoveServers{Servers: make([]MoveServer, 0, len(sv.Servers))}
		seen := map[string]bool{}
		for i, s := range sv.Servers {
			at := fmt.Sprintf("servers.servers[%d]", i)
			id, ok := cleanLabel(s.ID, maxMoveServerIDLen)
			if !ok || id == "" || strings.ContainsRune(id, ' ') {
				return nil, dataField(at+".id", "must be a server id")
			}
			if seen[id] {
				continue
			}
			seen[id] = true
			name, ok := cleanLabel(s.Name, maxMoveServerNameLen)
			if !ok {
				return nil, dataField(at+".name", fmt.Sprintf("must be at most %d characters", maxMoveServerNameLen))
			}
			host := strings.ToLower(strings.TrimSpace(s.Hostname))
			if !validHost(host) {
				return nil, dataField(at+".hostname", "must be a host name or IP address")
			}
			if s.Port < 1 || s.Port > 65535 {
				return nil, dataField(at+".port", "must be 1-65535")
			}
			chans, err := cleanChannels(s.Channels, at+".channels")
			if err != nil {
				return nil, err
			}
			order, err := cleanChannelKeys(s.ChannelOrder, at+".channel_order")
			if err != nil {
				return nil, err
			}
			active := ""
			for _, c := range chans {
				if strings.EqualFold(c, s.ActiveChannel) {
					active = c
				}
			}
			res.Servers = append(res.Servers, MoveServer{ID: id, Name: name, Hostname: host, Port: s.Port, TLS: s.TLS,
				Channels: chans, ActiveChannel: active, ChannelOrder: order})
		}
		if seen[sv.ActiveServerID] {
			res.ActiveServerID = sv.ActiveServerID
		}
		out.Servers = res
	}

	if len(in.Networks) > maxMoveNetworks {
		return nil, dataField("networks", fmt.Sprintf("may have at most %d entries", maxMoveNetworks))
	}
	seen := map[string]bool{}
	for i, n := range in.Networks {
		at := fmt.Sprintf("networks[%d]", i)
		name, ok := cleanLabel(n.Name, maxMoveServerNameLen)
		if !ok {
			return nil, dataField(at+".name", fmt.Sprintf("must be at most %d characters", maxMoveServerNameLen))
		}
		host := strings.ToLower(strings.TrimSpace(n.Hostname))
		if !validHost(host) {
			return nil, dataField(at+".hostname", "must be a host name or IP address")
		}
		if n.Port < 1 || n.Port > 65535 {
			return nil, dataField(at+".port", "must be 1-65535")
		}
		key := fmt.Sprintf("%s:%d", host, n.Port)
		if seen[key] {
			continue
		}
		seen[key] = true
		out.Networks = append(out.Networks, MoveNetwork{Name: name, Hostname: host, Port: n.Port, TLS: n.TLS, TLSInsecure: n.TLS && n.TLSInsecure})
	}
	return out, nil
}

func cleanChannels(in []string, at string) ([]string, error) {
	if len(in) > maxMoveChannels {
		return nil, dataField(at, fmt.Sprintf("may have at most %d entries", maxMoveChannels))
	}
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, c := range in {
		c = strings.TrimSpace(c)
		if !validChannel(c) {
			return nil, dataField(at, fmt.Sprintf("has something that isn't a channel name: %q", truncate(c, 64)))
		}
		if k := strings.ToLower(c); !seen[k] {
			seen[k] = true
			out = append(out, c)
		}
	}
	return out, nil
}

// cleanChannelKeys: the app's sidebar order (lower-cased channel keys).
func cleanChannelKeys(in []string, at string) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > maxMoveChannels {
		return nil, dataField(at, fmt.Sprintf("may have at most %d entries", maxMoveChannels))
	}
	out := make([]string, 0, len(in))
	for _, k := range in {
		if k == "" || len(k) > maxMoveChannelLen || !textutil.Storable(k) || strings.ContainsAny(k, " \r\n\t,") {
			return nil, dataField(at, "has an entry that isn't a channel key")
		}
		out = append(out, k)
	}
	return out, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
