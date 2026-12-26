// Package audit records security-relevant events. Recording never fails the
// caller's operation; errors are logged.
package audit

import (
	"context"
	"time"

	"github.com/boson-chat/auth/internal/db/repositories"
	auditrepo "github.com/boson-chat/auth/internal/db/repositories/audit"
	"github.com/boson-chat/auth/internal/ids"
	"github.com/boson-chat/auth/internal/logger"
	"github.com/boson-chat/auth/internal/reqmeta"
)

// Event names.
const (
	EventRegister             = "register"
	EventEmailVerified        = "email_verified"
	EventLogin                = "login"
	EventLoginFailed          = "login_failed"
	EventLogout               = "logout"
	EventRefreshReuse         = "refresh_token_reuse"
	EventPasswordResetRequest = "password_reset_requested"
	EventPasswordResetSSO     = "password_reset_sso" // forgot password, account signs in through IdPs (meta: providers)
	EventPasswordReset        = "password_reset"
	EventPasswordChanged      = "password_changed"
	EventSessionRevoked       = "session_revoked"
	EventInternalVerify       = "internal_verify_password"
	EventAdminUserCreated     = "admin_user_created"
	EventAdminUserDisabled    = "admin_user_disabled"
	EventAdminUserEnabled     = "admin_user_enabled"
	EventAdminRoleChanged     = "admin_role_changed"
	EventAdminSessionRevoked  = "admin_session_revoked"
	EventAdminInviteCreated   = "admin_invite_created"
	EventAdminInviteRevoked   = "admin_invite_revoked"
	EventKeyCreated           = "signing_key_created"
	EventSettingsUpdated      = "settings_updated"
	// EventConfigReloaded: the stack config file changed (meta: actor
	// "config file", changed keys).
	EventConfigReloaded     = "config_reloaded"
	EventAdminResetSent     = "admin_password_reset_sent"
	EventAdminVerifySent    = "admin_verification_sent"
	EventSSOLinked          = "sso_identity_linked"
	EventSSOUnlinked        = "sso_identity_unlinked"
	EventSSOFailed          = "sso_login_failed"
	EventSSOProviderCreated = "sso_provider_created"
	EventSSOProviderUpdated = "sso_provider_updated"
	EventSSOProviderDeleted = "sso_provider_deleted"
	EventRoleCreated        = "role_created"
	EventRoleUpdated        = "role_updated"
	EventRoleDeleted        = "role_deleted"
	EventUserRolesChanged   = "user_roles_changed"
	// EventRoleChannelsUpdated: PUT /v1/admin/roles/{id}/channels (meta:
	// role_id, name, old, new, added, removed).
	EventRoleChannelsUpdated = "role_channels_updated"
	// EventChannelAccessUpdated: PUT /v1/admin/channel-access (meta:
	// private: the private channels now, made_private, made_public).
	EventChannelAccessUpdated = "channel_access_updated"
	// EventEmailTestSent: POST /internal/email/test (meta: template, to,
	// outcome, logged_only).
	EventEmailTestSent = "email_test_sent"
	// NickServ account backend (docs/nickserv.md): a local record created
	// for / linked to a NickServ account (meta: account, existing), and a
	// sign-in refused because the name was registered again on IRC (meta:
	// account, old/new services ids).
	EventNickServLinked       = "nickserv_account_linked"
	EventNickServReregistered = "nickserv_account_reregistered"
	// Federated login (docs/federation.md). Home side: an assertion issued
	// (meta: audience). Remote side: a refused federated sign-in (meta:
	// reason, domain) and a successful one (meta: identity, domain,
	// created), ban / unban of an identity, sessions of a home domain
	// ended (meta: domain, revoked), a block list change that dropped accounts
	// (meta: domains, accounts, sessions_revoked) and settings changes
	// (meta.old / meta.new).
	EventFederationAssertion       = "federation_assertion_issued"
	EventFederationLoginFailed     = "federation_login_failed"
	EventFederationBanned          = "federation_identity_banned"
	EventFederationUnbanned        = "federation_identity_unbanned"
	EventFederationLogin           = "federation_login"
	EventFederationSessionsRevoked = "federation_domain_sessions_revoked"
	EventFederationDomainBlocked   = "federation_domain_blocked"
	EventFederationSettingsUpdated = "federation_settings_updated"
	// Account moves (docs/federation.md#account-moves). New server: a move
	// request (meta: from, move_id), a bundle taken (meta: from, kind,
	// move_id) or refused (meta: reason, domain). Old server: the account
	// moved (meta: moved_to, old_account), the other server refused it
	// (meta: to, code, status), an export file (meta: to), the old-account
	// choice changed (meta: old_account, was), the move undone (meta:
	// moved_to), a moved account deleted (meta: user_id).
	EventMoveRequested       = "account_move_requested"
	EventMoveReceived        = "account_move_received"
	EventMoveRefused         = "account_move_refused"
	EventMovedOut            = "account_moved"
	EventMoveFailed          = "account_move_failed"
	EventMoveExported        = "account_move_exported"
	EventMoveUpdated         = "account_move_updated"
	EventMoveUndone          = "account_move_undone"
	EventMovedAccountDeleted = "moved_account_deleted"
)

type AuditServiceImpl interface {
	// Record stores an event. userID may be "" (unknown user).
	Record(ctx context.Context, userID, event string, meta map[string]any)
	// RecordTarget stores an event by actorID about targetUserID (admin actions).
	RecordTarget(ctx context.Context, actorID, targetUserID, event string, meta map[string]any)
	List(ctx context.Context, f auditrepo.Filter) ([]*auditrepo.EntryView, error)
}

type AuditService struct {
	Repository auditrepo.AuditRepositoryImpl
}

func NewAuditService(repo auditrepo.AuditRepositoryImpl) AuditServiceImpl {
	return &AuditService{Repository: repo}
}

func (s *AuditService) Record(ctx context.Context, userID, event string, meta map[string]any) {
	s.RecordTarget(ctx, userID, "", event, meta)
}

func (s *AuditService) RecordTarget(ctx context.Context, userID, targetUserID, event string, meta map[string]any) {
	rm := reqmeta.From(ctx)
	if rm.Via != "" {
		// Acting API: the event is the user's, made through another service.
		m := make(map[string]any, len(meta)+1)
		for k, v := range meta {
			m[k] = v
		}
		m["via"] = rm.Via
		meta = m
	}
	e := &auditrepo.Entry{
		ID:    ids.New(ids.Audit),
		Event: event,
		IP:    rm.IP,
		Meta:  repositories.JSONB(meta),
		At:    time.Now().UTC(),
	}
	if userID != "" {
		e.UserID = &userID
	}
	if targetUserID != "" {
		e.TargetUserID = &targetUserID
	}
	if err := s.Repository.Create(ctx, e); err != nil {
		logger.FromCtx(ctx).Error().Err(err).Str("event", event).Msg("audit log write failed")
	}
}

func (s *AuditService) List(ctx context.Context, f auditrepo.Filter) ([]*auditrepo.EntryView, error) {
	return s.Repository.List(ctx, f)
}
