package idp

import (
	"net"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/boson-chat/auth/internal/apperr"
	"github.com/boson-chat/auth/internal/textutil"
)

// PasswordReset is where a provider's users reset their password, from the
// provider config keys password_reset_url and password_reset_params
// (docs/sso.md). Accounts that sign in only through the provider are sent
// there instead of getting a Boson password.
type PasswordReset struct {
	// URL is the provider's own reset page ("" = none: OIDC then uses a
	// sign-in with Params, SAML has no link).
	URL string `json:"password_reset_url,omitempty"`
	// Params are extra OIDC authorization-request parameters of a reset
	// sign-in (/v1/sso/{slug}/start?reset=1), e.g. Logto's
	// first_screen=reset_password.
	Params map[string]string `json:"password_reset_params,omitempty"`
}

const (
	maxResetURL      = 1024
	maxResetParams   = 10
	maxResetParamVal = 256
)

var resetParamKeyRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// reservedParams are authorization-request parameters Boson sets itself (or
// that would change what the request means); password_reset_params can't
// override them.
var reservedParams = map[string]bool{
	"client_id": true, "client_secret": true, "redirect_uri": true, "state": true, "nonce": true,
	"response_type": true, "response_mode": true, "scope": true, "request": true, "request_uri": true,
	"claims": true, "id_token_hint": true, "registration": true,
	"code_challenge": true, "code_challenge_method": true,
}

// ReservedResetParam reports whether key may not be set in
// password_reset_params.
func ReservedResetParam(key string) bool {
	k := strings.ToLower(key)
	return reservedParams[k] || strings.HasPrefix(k, "code_challenge")
}

func loopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// NormalizePasswordReset validates and cleans r for a provider kind:
// URL absolute https (http only for loopback hosts or with allowHTTP, as
// issuers and metadata URLs), Params only for OIDC, simple strings, no
// protocol parameters.
func NormalizePasswordReset(r PasswordReset, allowParams, allowHTTP bool) (PasswordReset, error) {
	r.URL = strings.TrimSpace(r.URL)
	if r.URL != "" {
		u, err := url.Parse(r.URL)
		if err != nil || !u.IsAbs() || u.Host == "" || u.User != nil || len(r.URL) > maxResetURL || !textutil.Storable(r.URL) ||
			strings.ContainsFunc(r.URL, unicode.IsSpace) {
			return r, apperr.Invalid("password_reset_url must be an absolute URL")
		}
		switch {
		case u.Scheme == "https":
		case u.Scheme == "http" && (allowHTTP || loopbackHost(u.Hostname())):
		default:
			return r, apperr.Invalid("password_reset_url must use https")
		}
	}
	if len(r.Params) == 0 {
		r.Params = nil
		return r, nil
	}
	if !allowParams {
		return r, apperr.Invalid("password_reset_params only applies to oidc providers")
	}
	if len(r.Params) > maxResetParams {
		return r, apperr.Invalid("password_reset_params: at most 10 parameters")
	}
	for k, v := range r.Params {
		if !resetParamKeyRE.MatchString(k) {
			return r, apperr.Invalid("password_reset_params: names are 1-64 of A-Z a-z 0-9 _ . -")
		}
		if ReservedResetParam(k) {
			return r, apperr.Invalid("password_reset_params can't set " + k + "; Boson sets it")
		}
		if len(v) > maxResetParamVal || !textutil.Storable(v) || strings.ContainsFunc(v, unicode.IsControl) {
			return r, apperr.Invalid("password_reset_params: values are single-line strings of at most 256 bytes")
		}
	}
	return r, nil
}
