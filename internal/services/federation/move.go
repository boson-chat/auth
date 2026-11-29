package federation

// Account moves (docs/federation.md#account-moves): a user brings their
// account from one Boson server (the old server, A) to another (the new
// server, B). It extends federated login: the same discovery (boson.json
// federation), keys (JWKS), trust policy (mode, allow, block, directory)
// and replay cache.
//
//   B  POST /v1/federation/move-requests  (B's access token, {from: A})
//        → a pending import and a one-time ticket (proves the B account)
//   A  POST /v1/federation/moves          (A's access token, {to: B, ticket, data})
//        → A signs a bundle (typ boson-move+jwt, aud B's issuer, 5 min,
//          single use) and POSTs it to B's inbox, only if A trusts B
//   B  POST /v1/federation/moves/inbox    ({bundle}, server to server)
//        → B checks it like an assertion (and that it trusts A), takes the
//          ticket, keeps the data and updates the account
//   A  marks the old account "moved to user@B"
//
// The export file flow signs the same bundle (kind "file", 24 h) for the
// user to download from A and upload on B (POST /v1/federation/moves/import
// with B's access token); the servers don't need to trust each other for it.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/boson-chat/auth/config"
	"github.com/boson-chat/auth/internal/apperr"
	"github.com/boson-chat/auth/internal/db/repositories"
	"github.com/boson-chat/auth/internal/db/repositories/accountmove"
	"github.com/boson-chat/auth/internal/ids"
	"github.com/boson-chat/auth/internal/logger"
	"github.com/boson-chat/auth/internal/opaque"
	"github.com/boson-chat/auth/internal/services/audit"
	"github.com/boson-chat/auth/internal/services/authn"
	"github.com/boson-chat/auth/internal/services/token"
	"github.com/boson-chat/auth/internal/textutil"
	"github.com/golang-jwt/jwt/v5"
)

// Lifetimes.
const (
	// MoveTransferTTL is a server-to-server bundle's lifetime.
	MoveTransferTTL = 5 * time.Minute
	// MoveFileTTL is an export file's: long enough to download it on one
	// device and upload it on another.
	MoveFileTTL = 24 * time.Hour
	// MoveRequestTTL is how long a pending move request (its ticket) waits
	// for the old server's bundle.
	MoveRequestTTL = 15 * time.Minute
	// MoveDeleteDelay: an old account the user chose to delete goes this
	// long after the move (a pointer until then).
	MoveDeleteDelay = 30 * 24 * time.Hour
	// moveImportKeep: completed imports (their data) are kept this long.
	moveImportKeep = 30 * 24 * time.Hour
	// maxPendingMoves bounds a user's open move requests.
	maxPendingMoves = 5
	// moveTicketPrefix marks move tickets.
	moveTicketPrefix = "bmt_"
	// MaxBundleBytes bounds a bundle (the JWT).
	MaxBundleBytes = 512 << 10
)

// StatusExpired is a pending import past its expiry, as reported.
const StatusExpired = "expired"

// Move kinds (the bundle's move.kind).
const (
	MoveKindTransfer = accountmove.KindTransfer
	MoveKindFile     = accountmove.KindFile
)

// Account move errors.
var (
	ErrMovesInOff   = apperr.New(http.StatusForbidden, "moves_off", "this server doesn't accept accounts moved from other servers")
	ErrMovesOutOff  = apperr.New(http.StatusForbidden, "moves_off", "this server doesn't let accounts move to other servers")
	ErrAlreadyMoved = apperr.New(http.StatusConflict, "already_moved",
		"this account already moved; undo that move first")
	ErrAccountMoved = apperr.New(http.StatusForbidden, "account_moved", "this account moved to another server")
	ErrNotMoved     = apperr.New(http.StatusNotFound, "not_moved", "this account hasn't moved")
	ErrBadBundle    = apperr.New(http.StatusUnauthorized, "bad_bundle", "the move bundle is invalid or expired")
	ErrBadTicket    = apperr.New(http.StatusUnauthorized, "bad_ticket", "the move request is unknown, already used or expired")
	ErrMoveRefused  = apperr.New(http.StatusBadGateway, "move_refused", "the other server refused the move")
	ErrTooManyMoves = apperr.New(http.StatusTooManyRequests, "too_many_move_requests",
		"too many open move requests; finish or wait for one to expire")
	errNoMoveImport = apperr.New(http.StatusNotFound, "not_found", "no such move")
)

// ---- shapes ---------------------------------------------------------------

// MovesMetadata is boson-federation.json's moves block.
type MovesMetadata = MovesInfo

// MoveRequestResult is a new move request: the pending import and its
// ticket (shown once).
type MoveRequestResult struct {
	Import *accountmove.Import
	Ticket string
	// Source is the old server's discovery.
	Source *Discovery
}

// MoveOutInput is POST /v1/federation/moves.
type MoveOutInput struct {
	// To is the new server's domain (boson.chat).
	To string `json:"to"`
	// Ticket is the new server's move request ticket.
	Ticket string `json:"ticket"`
	// OldAccount: keep | pointer (default) | delete.
	OldAccount string          `json:"old_account"`
	Data       json.RawMessage `json:"data"`
}

// MoveFile is an export file (the bundle with what the app shows before
// uploading it).
type MoveFile struct {
	Format    string    `json:"format"`
	Version   int       `json:"version"`
	From      string    `json:"from"`
	To        string    `json:"to"`
	Audience  string    `json:"audience"`
	ExpiresAt time.Time `json:"expires_at"`
	Bundle    string    `json:"bundle"`
}

// MoveFileFormat is MoveFile.Format.
const MoveFileFormat = "boson-move"

// moveClaim is the bundle's "move" claim.
type moveClaim struct {
	Version    int             `json:"version"`
	Kind       string          `json:"kind"`
	Ticket     string          `json:"ticket,omitempty"`
	OldAccount string          `json:"old_account,omitempty"`
	Data       json.RawMessage `json:"data"`
}

type bundleClaims struct {
	BosonDomain       string    `json:"boson_domain"`
	PreferredUsername string    `json:"preferred_username"`
	Name              string    `json:"name"`
	Move              moveClaim `json:"move"`
	jwt.RegisteredClaims
}

// verifiedBundle is a bundle that passed every check.
type verifiedBundle struct {
	issuer, subject, domain, username string
	kind, ticket                      string
	data                              *MoveData
}

func (v *verifiedBundle) identity() string { return v.username + "@" + v.domain }

// ValidOldAccount reports whether v is an old_account choice.
func ValidOldAccount(v string) bool {
	switch v {
	case accountmove.OldAccountKeep, accountmove.OldAccountPointer, accountmove.OldAccountDelete:
		return true
	}
	return false
}

// ---- metadata -------------------------------------------------------------

func (s *FederationService) movesMetadata(st Settings) *MovesMetadata {
	base := s.Config.HTTPConfig.PublicURL
	on := st.Mode != config.FederationOff
	return &MovesMetadata{
		Version: 1, In: on && st.MovesIn, Out: on && st.MovesOut,
		RequestsEndpoint: base + "/v1/federation/move-requests",
		Inbox:            base + "/v1/federation/moves/inbox",
		ImportEndpoint:   base + "/v1/federation/moves/import",
		MoveEndpoint:     base + "/v1/federation/moves",
		ExportEndpoint:   base + "/v1/federation/moves/export",
	}
}

// ---- shared checks --------------------------------------------------------

// cleanDomain normalises a domain the user typed ("https://Boson.Chat/" →
// boson.chat).
func cleanDomain(field, d string) (string, error) {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimPrefix(strings.TrimPrefix(d, "https://"), "http://")
	d = strings.TrimSuffix(strings.TrimSuffix(d, "/"), ".")
	if len(d) > 253 || !config.ValidDomain(d) {
		return "", apperr.InvalidField(field, "must be a server's domain, e.g. boson.chat")
	}
	return d, nil
}

// localMover: the account must be this server's own (not federated) and
// enabled.
func (s *FederationService) localMover(ctx context.Context, p *authn.Principal) error {
	if p == nil || p.User == nil {
		return apperr.ErrUnauthenticated
	}
	if p.User.Disabled() {
		return apperr.ErrAccountDisabled
	}
	fed, err := s.IsFederated(ctx, p.UserID)
	if err != nil {
		return err
	}
	if fed {
		return ErrFederatedAccount.WithMessage("an account from another server can't be moved from here; move it from its own server")
	}
	return nil
}

// otherServer is the policy for another server's domain that needs no
// network, then its discovery: blocked domains (and, with trust, unlisted
// ones in allowlist mode) are refused, and the server must publish moves.
func (s *FederationService) otherServer(ctx context.Context, st Settings, domain string, trust bool) (*Discovery, error) {
	if domain == st.Domain {
		return nil, apperr.Invalid("that's this server")
	}
	if config.DomainListMatches(st.Block, domain) {
		return nil, ErrDomainBlocked.WithMessage("this server doesn't work with " + domain)
	}
	if trust && st.Mode == config.FederationAllowlist && !config.DomainListMatches(st.Allow, domain) {
		return nil, ErrNotTrusted.WithMessage("this server only works with servers its admins have approved, and " + domain + " isn't one of them")
	}
	disc, err := s.remote.discovery(ctx, domain)
	if err != nil {
		logger.FromCtx(ctx).Warn().Err(err).Str("domain", domain).Msg("federation: move discovery failed")
		return nil, ErrDiscovery.WithMessage("couldn't find a Boson server at " + domain)
	}
	if disc.Issuer == s.issuer() {
		return nil, apperr.Invalid("that's this server")
	}
	if disc.Accepts == config.FederationOff {
		return nil, ErrDiscovery.WithMessage(domain + " has federation turned off")
	}
	return disc, nil
}

// trusted applies the directory check (directory mode) to a server that
// passed otherServer with trust.
func (s *FederationService) trusted(ctx context.Context, st Settings, domain string, disc *Discovery) error {
	if st.Mode != config.FederationDirectory {
		return nil
	}
	hosts := []string{domain}
	if h := disc.IRCHost; h != "" && h != domain && strings.HasSuffix(h, "."+domain) {
		hosts = append(hosts, h)
	}
	ok, err := s.remote.listed(ctx, st.DirectoryURL, hosts)
	if err != nil && !ok {
		logger.FromCtx(ctx).Warn().Err(err).Str("domain", domain).Msg("federation: move directory lookup failed")
		return ErrDiscovery.WithMessage("couldn't check the directory")
	}
	if !ok {
		return ErrNotTrusted.WithMessage("this server only works with verified servers, and " + domain + " isn't verified in the directory")
	}
	return nil
}

func ticketHash(t string) string { return hex.EncodeToString(opaque.Hash(t)) }

// ---- new server: requests, inbox, file import -------------------------------

// RequestMove starts a move into the caller's account from the server at
// from (B side): the pending import and the ticket the old server's
// bundle must carry.
func (s *FederationService) RequestMove(ctx context.Context, p *authn.Principal, from string) (*MoveRequestResult, error) {
	st, err := s.Settings(ctx)
	if err != nil {
		return nil, err
	}
	if st.Mode == config.FederationOff {
		return nil, ErrFederationOff
	}
	if !st.MovesIn {
		return nil, ErrMovesInOff
	}
	if err := s.localMover(ctx, p); err != nil {
		return nil, err
	}
	domain, err := cleanDomain("from", from)
	if err != nil {
		return nil, err
	}
	disc, err := s.otherServer(ctx, st, domain, true)
	if err != nil {
		return nil, err
	}
	if disc.Moves == nil || !disc.Moves.Out || disc.Moves.MoveEndpoint == "" {
		return nil, ErrMovesOutOff.WithMessage(domain + " doesn't let accounts move to other servers")
	}
	if err := s.trusted(ctx, st, domain, disc); err != nil {
		return nil, err
	}
	now := s.now()
	n, err := s.Moves.CountPending(ctx, p.UserID, now)
	if err != nil {
		return nil, err
	}
	if n >= maxPendingMoves {
		return nil, ErrTooManyMoves
	}
	ticket := opaque.New(moveTicketPrefix)
	h := ticketHash(ticket)
	imp := &accountmove.Import{
		ID: ids.New(ids.MoveImport), UserID: p.UserID, Kind: accountmove.KindTransfer, Status: accountmove.StatusPending,
		SourceDomain: domain, TicketHash: &h, CreatedAt: now, ExpiresAt: now.Add(MoveRequestTTL),
	}
	if err := s.Moves.CreateImport(ctx, imp); err != nil {
		return nil, err
	}
	s.Audit.Record(ctx, p.UserID, audit.EventMoveRequested, map[string]any{"from": domain, "move_id": imp.ID})
	return &MoveRequestResult{Import: imp, Ticket: ticket, Source: disc}, nil
}

// MoveImport is one of userID's imports (404 for another user's).
func (s *FederationService) MoveImport(ctx context.Context, userID, id string) (*accountmove.Import, error) {
	imp, err := s.Moves.GetImport(ctx, id)
	if errors.Is(err, repositories.ErrNotFound) || (err == nil && imp.UserID != userID) {
		return nil, errNoMoveImport
	}
	if err == nil && imp.Status == accountmove.StatusPending && !s.now().Before(imp.ExpiresAt) {
		imp.Status = StatusExpired
	}
	return imp, err
}

// MovedFrom is the identity userID's newest completed import came from
// ("" when none).
func (s *FederationService) MovedFrom(ctx context.Context, userID string) (string, error) {
	imp, err := s.Moves.LatestCompleted(ctx, userID)
	if errors.Is(err, repositories.ErrNotFound) {
		return "", nil
	}
	if err != nil || imp.SourceIdentity == nil {
		return "", err
	}
	return *imp.SourceIdentity, nil
}

// refuseMove audits a refused bundle.
func (s *FederationService) refuseMove(ctx context.Context, err error, reason, domain string) error {
	s.Audit.Record(ctx, "", audit.EventMoveRefused, map[string]any{"reason": reason, "domain": domain})
	return err
}

// verifyBundle checks a bundle like Login checks an assertion: typ, the
// old server's discovery and keys, audience (this server), lifetime, replay
// and, for transfers (not files), the trust policy. kind is the kind the
// endpoint takes.
func (s *FederationService) verifyBundle(ctx context.Context, st Settings, raw, kind string) (*verifiedBundle, error) {
	if st.Mode == config.FederationOff {
		return nil, ErrFederationOff
	}
	if !st.MovesIn {
		return nil, ErrMovesInOff
	}
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > MaxBundleBytes {
		return nil, s.refuseMove(ctx, ErrBadBundle, "malformed", "")
	}
	var peek bundleClaims
	unverified, _, err := jwt.NewParser().ParseUnverified(raw, &peek)
	if err != nil {
		return nil, s.refuseMove(ctx, ErrBadBundle, "malformed", "")
	}
	if typ, _ := unverified.Header["typ"].(string); typ != token.TypMove {
		return nil, s.refuseMove(ctx, ErrBadBundle, "wrong_typ", "")
	}
	domain, iss := strings.ToLower(peek.BosonDomain), peek.Issuer
	if !config.ValidDomain(domain) || config.ValidateServiceURL(iss, s.Config.FederationConfig.AllowHTTP) != nil {
		return nil, s.refuseMove(ctx, ErrBadBundle, "bad_issuer_or_domain", domain)
	}
	if iss == s.issuer() || domain == st.Domain {
		return nil, s.refuseMove(ctx, ErrBadBundle, "own_issuer", domain)
	}
	if peek.Move.Kind != kind {
		return nil, s.refuseMove(ctx, ErrBadBundle.WithMessage("that's not a "+map[string]string{
			MoveKindTransfer: "server-to-server move", MoveKindFile: "move file"}[kind]), "wrong_kind", domain)
	}
	transfer := kind == MoveKindTransfer
	disc, err := s.otherServer(ctx, st, domain, transfer)
	if err != nil {
		return nil, s.refuseMove(ctx, err, "untrusted_or_unreachable", domain)
	}
	if disc.Issuer != iss {
		return nil, s.refuseMove(ctx, ErrBadBundle, "issuer_mismatch", domain)
	}

	var keyErr error
	var c bundleClaims
	_, err = jwt.ParseWithClaims(raw, &c, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("missing kid")
		}
		k, err := s.remote.key(ctx, disc.JWKSURI, kid)
		if err != nil && !errors.Is(err, errUnknownKey) {
			keyErr = err
		}
		return k, err
	},
		jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}),
		jwt.WithIssuer(iss),
		jwt.WithAudience(s.issuer()),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(clockSkew),
		jwt.WithTimeFunc(s.Now),
	)
	if keyErr != nil {
		logger.FromCtx(ctx).Warn().Err(keyErr).Str("domain", domain).Msg("federation: move JWKS fetch failed")
		return nil, s.refuseMove(ctx, ErrDiscovery, "jwks_failed", domain)
	}
	if err != nil {
		reason := "invalid"
		switch {
		case errors.Is(err, jwt.ErrTokenExpired):
			reason = "expired"
		case errors.Is(err, jwt.ErrTokenInvalidAudience):
			reason = "wrong_audience"
		case errors.Is(err, jwt.ErrTokenSignatureInvalid), errors.Is(err, jwt.ErrTokenUnverifiable):
			reason = "bad_signature"
		}
		return nil, s.refuseMove(ctx, ErrBadBundle, reason, domain)
	}
	ttl := MoveTransferTTL
	if !transfer {
		ttl = MoveFileTTL
	}
	now := s.now()
	if c.IssuedAt == nil || c.ExpiresAt == nil || c.ExpiresAt.Sub(c.IssuedAt.Time) > ttl || c.ExpiresAt.After(now.Add(ttl+clockSkew)) {
		return nil, s.refuseMove(ctx, ErrBadBundle, "lifetime", domain)
	}
	if c.Subject == "" || len(c.Subject) > 256 || !textutil.Storable(c.Subject) || c.ID == "" || len(c.ID) > 256 ||
		strings.ToLower(c.BosonDomain) != domain || c.Move.Version != 1 || c.Move.Kind != kind {
		return nil, s.refuseMove(ctx, ErrBadBundle, "missing_claims", domain)
	}
	homeUser := strings.TrimSpace(c.PreferredUsername)
	if homeUser == "" || len(homeUser) > 64 || !textutil.Storable(homeUser) || strings.ContainsAny(homeUser, "@ \t") {
		return nil, s.refuseMove(ctx, ErrBadBundle, "bad_username", domain)
	}
	if transfer && (!strings.HasPrefix(c.Move.Ticket, moveTicketPrefix) || len(c.Move.Ticket) > 128) {
		return nil, s.refuseMove(ctx, ErrBadTicket, "bad_ticket", domain)
	}
	data, err := CleanMoveData(c.Move.Data)
	if err != nil {
		return nil, s.refuseMove(ctx, ErrBadBundle.WithMessage("the move bundle's content is invalid: "+err.Error()), "bad_data", domain)
	}

	// Single use: the jti once, until it expires (move bundles have their
	// own namespace in the replay cache).
	sum := sha256.Sum256([]byte("move " + iss + " " + c.ID))
	fresh, err := s.Repo.MarkSeen(ctx, hex.EncodeToString(sum[:]), c.ExpiresAt.Add(clockSkew))
	if err != nil {
		return nil, err
	}
	if !fresh {
		return nil, s.refuseMove(ctx, ErrReplayed.WithMessage("the move bundle was already used"), "replayed", domain)
	}
	if transfer {
		if err := s.trusted(ctx, st, domain, disc); err != nil {
			return nil, s.refuseMove(ctx, err, "not_trusted", domain)
		}
	}
	if banned, err := s.Repo.IsBanned(ctx, iss, c.Subject); err != nil {
		return nil, err
	} else if banned {
		return nil, s.refuseMove(ctx, ErrIdentityBanned, "identity_banned", domain)
	}
	return &verifiedBundle{issuer: iss, subject: c.Subject, domain: domain, username: homeUser,
		kind: kind, ticket: c.Move.Ticket, data: data}, nil
}

// applyImport updates the account from the bundle: the display name. The
// rest (servers, settings, networks, the avatar) belongs to the Boson API
// and the app, which read it from the import (GET
// /v1/federation/move-requests/{id}).
func (s *FederationService) applyImport(ctx context.Context, userID string, d *MoveData) error {
	if d.Profile.DisplayName == "" {
		return nil
	}
	return s.Users.SetDisplayName(ctx, userID, d.Profile.DisplayName)
}

// ReceiveMove is the inbox (B side): an old server's bundle for a pending
// request here. Returns the account it went into (user@this domain) and
// the import.
func (s *FederationService) ReceiveMove(ctx context.Context, raw string) (string, *accountmove.Import, error) {
	st, err := s.Settings(ctx)
	if err != nil {
		return "", nil, err
	}
	v, err := s.verifyBundle(ctx, st, raw, MoveKindTransfer)
	if err != nil {
		return "", nil, err
	}
	data, err := json.Marshal(v.data)
	if err != nil {
		return "", nil, err
	}
	var imp *accountmove.Import
	var identity string
	err = s.Tx.WithTx(ctx, func(ctx context.Context) error {
		var err error
		imp, err = s.Moves.PendingByTicketForUpdate(ctx, ticketHash(v.ticket))
		if errors.Is(err, repositories.ErrNotFound) {
			return ErrBadTicket
		}
		if err != nil {
			return err
		}
		now := s.now()
		if !now.Before(imp.ExpiresAt) || imp.SourceDomain != v.domain {
			return ErrBadTicket
		}
		u, err := s.Users.FindByIDForUpdate(ctx, imp.UserID)
		if err != nil {
			return err
		}
		if u.Disabled() {
			return apperr.ErrAccountDisabled
		}
		src := accountmove.Source{Issuer: v.issuer, Subject: v.subject, Identity: v.identity()}
		if err := s.Moves.Complete(ctx, imp.ID, src, data, now); err != nil {
			return err
		}
		if err := s.applyImport(ctx, u.ID, v.data); err != nil {
			return err
		}
		imp.Status, imp.CompletedAt, imp.Data = accountmove.StatusCompleted, &now, data
		imp.SourceIssuer, imp.SourceSubject, imp.SourceIdentity = &src.Issuer, &src.Subject, &src.Identity
		identity = u.Username + "@" + st.Domain
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrBadTicket) || errors.Is(err, apperr.ErrAccountDisabled) {
			return "", nil, s.refuseMove(ctx, err, "bad_ticket", v.domain)
		}
		return "", nil, err
	}
	logger.FromCtx(ctx).Info().Str("user_id", imp.UserID).Str("from", v.identity()).Msg("account move received")
	s.Audit.Record(ctx, imp.UserID, audit.EventMoveReceived, map[string]any{
		"from": v.identity(), "kind": MoveKindTransfer, "move_id": imp.ID,
	})
	return identity, imp, nil
}

// ImportMoveFile takes an export file's bundle into the caller's account
// (B side). No trust between the servers is needed, only the old server's
// signature (and that it isn't blocked here).
func (s *FederationService) ImportMoveFile(ctx context.Context, p *authn.Principal, raw string) (*accountmove.Import, error) {
	st, err := s.Settings(ctx)
	if err != nil {
		return nil, err
	}
	if st.Mode == config.FederationOff {
		return nil, ErrFederationOff
	}
	if !st.MovesIn {
		return nil, ErrMovesInOff
	}
	if err := s.localMover(ctx, p); err != nil {
		return nil, err
	}
	v, err := s.verifyBundle(ctx, st, raw, MoveKindFile)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(v.data)
	if err != nil {
		return nil, err
	}
	now := s.now()
	src := v.identity()
	imp := &accountmove.Import{
		ID: ids.New(ids.MoveImport), UserID: p.UserID, Kind: accountmove.KindFile, Status: accountmove.StatusCompleted,
		SourceDomain: v.domain, SourceIssuer: &v.issuer, SourceSubject: &v.subject, SourceIdentity: &src,
		Data: data, CreatedAt: now, ExpiresAt: now, CompletedAt: &now,
	}
	err = s.Tx.WithTx(ctx, func(ctx context.Context) error {
		if err := s.Moves.CreateImport(ctx, imp); err != nil {
			return err
		}
		return s.applyImport(ctx, p.UserID, v.data)
	})
	if err != nil {
		return nil, err
	}
	s.Audit.Record(ctx, p.UserID, audit.EventMoveReceived, map[string]any{"from": src, "kind": MoveKindFile, "move_id": imp.ID})
	return imp, nil
}

// ---- old server: move out, export, the pointer --------------------------------

// outgoing: the checks every move away from here shares.
func (s *FederationService) outgoing(ctx context.Context, p *authn.Principal, to string, data json.RawMessage) (Settings, string, *MoveData, error) {
	st, err := s.Settings(ctx)
	if err != nil {
		return st, "", nil, err
	}
	if st.Mode == config.FederationOff {
		return st, "", nil, ErrFederationOff
	}
	if !st.MovesOut {
		return st, "", nil, ErrMovesOutOff
	}
	if err := s.localMover(ctx, p); err != nil {
		return st, "", nil, err
	}
	if st.Domain == "" {
		return st, "", nil, errors.New("federation: FEDERATION_DOMAIN is not set and can't be derived from ISSUER")
	}
	m, err := s.Moved(ctx, p.UserID)
	if err != nil {
		return st, "", nil, err
	}
	if m != nil {
		return st, "", nil, ErrAlreadyMoved.WithMessage("this account already moved to " + m.MovedTo + "; undo that move first")
	}
	domain, err := cleanDomain("to", to)
	if err != nil {
		return st, "", nil, err
	}
	d, err := CleanMoveData(data)
	if err != nil {
		return st, "", nil, err
	}
	return st, domain, d, nil
}

func (s *FederationService) mintBundle(ctx context.Context, p *authn.Principal, st Settings, audience, kind, ticket, oldAccount string, d *MoveData) (string, time.Time, error) {
	raw, err := json.Marshal(d)
	if err != nil {
		return "", time.Time{}, err
	}
	ttl := MoveTransferTTL
	if kind == MoveKindFile {
		ttl = MoveFileTTL
	}
	return s.Tokens.MintMove(ctx, token.MoveBundle{User: p.User, Audience: audience, Domain: st.Domain, TTL: ttl,
		Move: moveClaim{Version: 1, Kind: kind, Ticket: ticket, OldAccount: oldAccount, Data: raw}})
}

// inboxAnswer is the new server's answer to a bundle.
type inboxAnswer struct {
	Identity string `json:"identity"`
	MoveID   string `json:"move_id"`
	Error    string `json:"error"`
	Message  string `json:"message"`
}

// MoveOut moves the caller's account to the server at in.To (A side): it
// signs the bundle and sends it to that server's inbox, but only to a
// server this one trusts, then marks this account "moved to user@B".
func (s *FederationService) MoveOut(ctx context.Context, p *authn.Principal, in MoveOutInput) (*accountmove.Move, error) {
	st, domain, d, err := s.outgoing(ctx, p, in.To, in.Data)
	if err != nil {
		return nil, err
	}
	old := strings.TrimSpace(in.OldAccount)
	if old == "" {
		old = accountmove.OldAccountPointer
	}
	if !ValidOldAccount(old) {
		return nil, apperr.InvalidField("old_account", "must be keep, pointer or delete")
	}
	ticket := strings.TrimSpace(in.Ticket)
	if !strings.HasPrefix(ticket, moveTicketPrefix) || len(ticket) > 128 || !textutil.Storable(ticket) {
		return nil, apperr.InvalidField("ticket", "must be the new server's move ticket")
	}
	// A retried move sees the other server's current settings.
	s.remote.forget(domain)
	disc, err := s.otherServer(ctx, st, domain, true)
	if err != nil {
		return nil, err
	}
	if disc.Moves == nil || !disc.Moves.In || disc.Moves.Inbox == "" {
		return nil, ErrMovesInOff.WithMessage(domain + " doesn't accept accounts moved from other servers")
	}
	if err := s.trusted(ctx, st, domain, disc); err != nil {
		return nil, err
	}
	bundle, _, err := s.mintBundle(ctx, p, st, disc.Issuer, MoveKindTransfer, ticket, old, d)
	if err != nil {
		return nil, err
	}
	var ans inboxAnswer
	status, err := s.remote.postJSON(ctx, disc.Moves.Inbox, map[string]string{"bundle": bundle}, &ans)
	if err != nil && status == 0 {
		logger.FromCtx(ctx).Warn().Err(err).Str("domain", domain).Msg("federation: move inbox unreachable")
		return nil, ErrMoveRefused.WithMessage("couldn't reach " + domain + "; try again")
	}
	if status != http.StatusOK {
		msg := strings.TrimSpace(textutil.Clean(ans.Message, 300))
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", status)
		}
		code := textutil.Clean(ans.Error, 64)
		logger.FromCtx(ctx).Info().Str("domain", domain).Int("status", status).Str("code", code).Msg("federation: move refused")
		s.Audit.Record(ctx, p.UserID, audit.EventMoveFailed, map[string]any{"to": domain, "code": code, "status": status})
		return nil, ErrMoveRefused.WithMessage(domain + " refused the move: " + strings.TrimSuffix(msg, "."))
	}
	user, host, ok := strings.Cut(ans.Identity, "@")
	if !ok || host != domain || user == "" || len(user) > 64 || strings.ContainsAny(user, "@ \t\r\n") || !textutil.Storable(user) {
		return nil, ErrMoveRefused.WithMessage(domain + " sent an answer this server doesn't understand")
	}
	now := s.now()
	m := &accountmove.Move{UserID: p.UserID, MovedTo: ans.Identity, TargetDomain: domain, TargetIssuer: disc.Issuer,
		OldAccount: old, MovedAt: now, UpdatedAt: now}
	if old == accountmove.OldAccountDelete {
		t := now.Add(MoveDeleteDelay)
		m.DeleteAfter = &t
	}
	if err := s.Moves.SaveMove(ctx, m); err != nil {
		return nil, err
	}
	logger.FromCtx(ctx).Info().Str("user_id", p.UserID).Str("moved_to", m.MovedTo).Msg("account moved")
	s.Audit.Record(ctx, p.UserID, audit.EventMovedOut, map[string]any{
		"moved_to": m.MovedTo, "old_account": old, "session_id": p.SessionID,
	})
	return m, nil
}

// ExportMove signs an export file for the server at to (A side). The
// account isn't marked moved: this server never hears whether the file was
// used.
func (s *FederationService) ExportMove(ctx context.Context, p *authn.Principal, to string, data json.RawMessage) (*MoveFile, error) {
	st, domain, d, err := s.outgoing(ctx, p, to, data)
	if err != nil {
		return nil, err
	}
	disc, err := s.otherServer(ctx, st, domain, false)
	if err != nil {
		return nil, err
	}
	if disc.Moves == nil || !disc.Moves.In || disc.Moves.ImportEndpoint == "" {
		return nil, ErrMovesInOff.WithMessage(domain + " doesn't accept accounts moved from other servers")
	}
	bundle, exp, err := s.mintBundle(ctx, p, st, disc.Issuer, MoveKindFile, "", "", d)
	if err != nil {
		return nil, err
	}
	s.Audit.Record(ctx, p.UserID, audit.EventMoveExported, map[string]any{"to": domain, "session_id": p.SessionID})
	return &MoveFile{Format: MoveFileFormat, Version: 1, From: p.User.Username + "@" + st.Domain, To: domain,
		Audience: disc.Issuer, ExpiresAt: exp, Bundle: bundle}, nil
}

// Moved is userID's move away from here (nil: it didn't move).
func (s *FederationService) Moved(ctx context.Context, userID string) (*accountmove.Move, error) {
	if s.Moves == nil {
		return nil, nil
	}
	m, err := s.Moves.GetMove(ctx, userID)
	if errors.Is(err, repositories.ErrNotFound) {
		return nil, nil
	}
	return m, err
}

// ReadOnly reports whether userID moved and left this account as a
// pointer (pointer or delete): its profile can't change and it can't sign
// in to other servers.
func (s *FederationService) ReadOnly(ctx context.Context, userID string) (bool, error) {
	m, err := s.Moved(ctx, userID)
	return m != nil && m.OldAccount != accountmove.OldAccountKeep, err
}

// SetOldAccount changes what happens to the moved account: keep, pointer
// or delete (in MoveDeleteDelay from now).
func (s *FederationService) SetOldAccount(ctx context.Context, p *authn.Principal, old string) (*accountmove.Move, error) {
	if !ValidOldAccount(old) {
		return nil, apperr.InvalidField("old_account", "must be keep, pointer or delete")
	}
	m, err := s.Moved(ctx, p.UserID)
	if err != nil {
		return nil, err
	}
	if m == nil {
		return nil, ErrNotMoved
	}
	now := s.now()
	prev := m.OldAccount
	m.OldAccount, m.UpdatedAt, m.DeleteAfter = old, now, nil
	if old == accountmove.OldAccountDelete {
		t := now.Add(MoveDeleteDelay)
		m.DeleteAfter = &t
	}
	if err := s.Moves.SaveMove(ctx, m); err != nil {
		return nil, err
	}
	s.Audit.Record(ctx, p.UserID, audit.EventMoveUpdated, map[string]any{"old_account": old, "was": prev})
	return m, nil
}

// UndoMove removes the pointer: the account is an ordinary one again (the
// new server keeps what it received).
func (s *FederationService) UndoMove(ctx context.Context, p *authn.Principal) error {
	m, err := s.Moved(ctx, p.UserID)
	if err != nil {
		return err
	}
	if m == nil {
		return ErrNotMoved
	}
	if err := s.Moves.DeleteMove(ctx, p.UserID); err != nil {
		return err
	}
	s.Audit.Record(ctx, p.UserID, audit.EventMoveUndone, map[string]any{"moved_to": m.MovedTo})
	return nil
}

// cleanupMoves prunes old imports and deletes the moved accounts whose
// users chose to delete them, once their time has come.
func (s *FederationService) cleanupMoves(ctx context.Context) error {
	if s.Moves == nil {
		return nil
	}
	now := s.now()
	if _, err := s.Moves.PruneImports(ctx, now.Add(-time.Hour), now.Add(-moveImportKeep)); err != nil {
		return err
	}
	deleted, err := s.Moves.DeleteDueAccounts(ctx, now)
	for _, id := range deleted {
		logger.FromCtx(ctx).Info().Str("user_id", id).Msg("moved account deleted")
		s.Audit.Record(ctx, "", audit.EventMovedAccountDeleted, map[string]any{"user_id": id})
	}
	return err
}
