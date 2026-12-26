// Package account handles registration, email verification, password
// reset/change and profile updates.
package account

import (
	"context"
	"errors"
	"net/http"
	"net/mail"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/boson-chat/auth/config"
	"github.com/boson-chat/auth/internal/apperr"
	"github.com/boson-chat/auth/internal/db"
	"github.com/boson-chat/auth/internal/db/repositories"
	"github.com/boson-chat/auth/internal/db/repositories/credential"
	"github.com/boson-chat/auth/internal/db/repositories/emailtoken"
	"github.com/boson-chat/auth/internal/db/repositories/role"
	"github.com/boson-chat/auth/internal/db/repositories/user"
	"github.com/boson-chat/auth/internal/ids"
	"github.com/boson-chat/auth/internal/logger"
	"github.com/boson-chat/auth/internal/nick"
	"github.com/boson-chat/auth/internal/opaque"
	"github.com/boson-chat/auth/internal/password"
	"github.com/boson-chat/auth/internal/services/audit"
	"github.com/boson-chat/auth/internal/services/email"
	"github.com/boson-chat/auth/internal/services/invite"
	"github.com/boson-chat/auth/internal/services/nsaccount"
	"github.com/boson-chat/auth/internal/services/session"
	"github.com/boson-chat/auth/internal/services/settings"
	"github.com/boson-chat/auth/internal/textutil"
	"github.com/boson-chat/auth/metrics"
)

const (
	EmailTokenPrefix  = "bse_"
	maxEmailLen       = 254
	maxDisplayNameLen = 64
)

var ErrInvalidPassword = apperr.New(403, "invalid_password", "current password is wrong")

// RegisterResult is a new account.
type RegisterResult struct {
	User *user.User
	// Verification is how the email gets verified: "email" (a Boson link
	// was sent) or "nickserv_code" (the services emailed a code for
	// POST /v1/register/confirm), "" = nothing to verify.
	Verification string
	// Message is the NickServ reply, NickServ backend only.
	Message string
}

// Verification kinds of RegisterResult.
const (
	VerificationEmail        = "email"
	VerificationNickServCode = "nickserv_code"
)

type RegisterInput struct {
	Username   string
	Email      string
	Password   string
	InviteCode string
	// ReturnTo ("" = none): a validated URL for the verification link's
	// page to send the user back to.
	ReturnTo string
}

type CreateUserInput struct {
	Username string
	Email    string
	Password string // empty = no password credential (SSO-only)
	// Role is user (default), admin (the Admin role) or owner (the Owner
	// role). Callers check the actor may assign it.
	Role          string
	EmailVerified bool
}

type AccountServiceImpl interface {
	Register(ctx context.Context, in RegisterInput) (*RegisterResult, error)
	// ConfirmRegistration submits a NickServ registration code (NickServ
	// backend); otherwise not_found.
	ConfirmRegistration(ctx context.Context, account, password, code string) error
	// CreateUser is the admin/CLI path: no registration mode or invite checks.
	CreateUser(ctx context.Context, actorID string, in CreateUserInput) (*user.User, error)
	VerifyEmail(ctx context.Context, token string) (*user.User, error)
	// ResendVerification sends a new link to userID's address, or to the
	// account with emailAddr. It reveals nothing: unknown, verified or
	// disabled accounts are silently skipped.
	// returnTo as RegisterInput.ReturnTo. email_not_configured without a
	// mail server (verification is off then).
	ResendVerification(ctx context.Context, userID, emailAddr, returnTo string) error
	// ForgotPassword emails a reset link to the stored address of the account
	// with that email. An account without a password that signs in through
	// an enabled identity provider gets, instead, an email pointing to the
	// provider's reset (one per provider). It always returns nil to clients,
	// except email_not_configured without a mail server (the same for
	// everyone).
	ForgotPassword(ctx context.Context, emailAddr string) error
	// SendPasswordReset emails userID a reset link (admin action). setup
	// words it as "choose your password" for a new account and uses
	// ACCOUNT_SETUP_TTL. Without a mail server nothing is sent and the
	// link is returned for the admin to hand over ("" when it was emailed).
	// Errors: not_found, no_email (when emailing), account_disabled,
	// federated_account, sso_account (no password, signs in through an
	// enabled identity provider).
	SendPasswordReset(ctx context.Context, userID string, setup bool) (link string, err error)
	// SendVerification emails userID a new verification link (admin action).
	// Errors: not_found, no_email, already_verified, account_disabled,
	// email_not_configured.
	SendVerification(ctx context.Context, userID string) error
	ResetPassword(ctx context.Context, token, newPassword string) error
	ChangePassword(ctx context.Context, userID, keepSessionID, current, newPassword string) error
	Get(ctx context.Context, userID string) (*user.User, error)
	UpdateProfile(ctx context.Context, userID string, displayName *string) (*user.User, error)
	// Cleanup deletes email tokens that expired more than a week ago.
	Cleanup(ctx context.Context) error
}

type Deps struct {
	Users       user.UserRepositoryImpl
	Credentials credential.CredentialRepositoryImpl
	EmailTokens emailtoken.EmailTokenRepositoryImpl
	Roles       role.RoleRepositoryImpl
	Tx          db.TxManagerImpl
	Invites     invite.InviteServiceImpl
	Sessions    session.SessionServiceImpl
	Email       email.EmailServiceImpl
	Audit       audit.AuditServiceImpl
	Settings    settings.SettingsServiceImpl
	Hasher      *password.Hasher
	Metrics     *metrics.Metrics
	Config      config.AccountConfig
	Now         func() time.Time
	// NickServ, when set (ACCOUNT_BACKEND=nickserv), owns passwords:
	// sign-up registers a NickServ account (if the services can) and
	// password changes / resets are refused.
	NickServ nsaccount.NickServAccountServiceImpl
	// Federated, when set, reports federated accounts (docs/federation.md):
	// they have no password here, so password resets don't apply.
	Federated func(ctx context.Context, userID string) (bool, error)
	// SSOProviders, when set, lists the enabled identity providers userID
	// has identities at (docs/sso.md). An account without a password that
	// has one resets its password there, not here.
	SSOProviders func(ctx context.Context, userID string) ([]SSOProvider, error)
}

// SSOProvider is an enabled identity provider an account signs in with.
type SSOProvider struct {
	Slug, DisplayName string
	// ResetURL is where to reset the password ("" = no link: a SAML
	// provider without password_reset_url).
	ResetURL string
}

// maxSSOResetEmails bounds the emails one forgot-password request sends to
// an account linked to several providers (one per provider).
const maxSSOResetEmails = 3

// ErrFederatedAccount: the account belongs to another Boson server.
var ErrFederatedAccount = apperr.New(http.StatusConflict, "federated_account",
	"this account signs in through its home server; it has no password here")

// ErrSSOAccount: the account has no password and signs in through an
// identity provider, where its password is reset.
var ErrSSOAccount = apperr.New(http.StatusConflict, "sso_account",
	"this account signs in through an identity provider; it has no password here")

// ssoOnly returns the enabled providers of an account that has no password
// (nil when it has one, or no enabled provider: then a Boson password is
// the only way back in, so resets work as before).
func (s *AccountService) ssoOnly(ctx context.Context, userID string) ([]SSOProvider, error) {
	if s.SSOProviders == nil {
		return nil, nil
	}
	_, err := s.Credentials.Get(ctx, userID)
	if err == nil {
		return nil, nil
	}
	if !errors.Is(err, repositories.ErrNotFound) {
		return nil, err
	}
	return s.SSOProviders(ctx, userID)
}

func providerNames(ps []SSOProvider) string {
	names := make([]string, 0, len(ps))
	for _, p := range ps {
		names = append(names, p.DisplayName)
	}
	switch len(names) {
	case 1:
		return names[0]
	case 2:
		return names[0] + " or " + names[1]
	}
	return strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
}

type AccountService struct {
	Deps
}

func NewAccountService(d Deps) AccountServiceImpl {
	if d.Now == nil {
		d.Now = time.Now
	}
	return &AccountService{Deps: d}
}

func (s *AccountService) now() time.Time { return s.Now().UTC() }

// NormalizeEmail validates a bare address (no display name).
func NormalizeEmail(addr string) (string, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", apperr.Invalid("email is required")
	}
	if len(addr) > maxEmailLen {
		return "", apperr.Invalid("email is too long")
	}
	if !textutil.Storable(addr) {
		return "", apperr.Invalid("email is not a valid address")
	}
	a, err := mail.ParseAddress(addr)
	if err != nil || a.Name != "" || a.Address != addr {
		return "", apperr.Invalid("email is not a valid address")
	}
	at := strings.LastIndexByte(addr, '@')
	if at < 1 || at == len(addr)-1 {
		return "", apperr.Invalid("email is not a valid address")
	}
	return addr, nil
}

// CleanDisplayName trims and validates a display name ("" is allowed).
func CleanDisplayName(n string) (string, error) {
	n = strings.TrimSpace(n)
	if utf8.RuneCountInString(n) > maxDisplayNameLen {
		return "", apperr.Invalid("display_name must be at most 64 characters")
	}
	if !utf8.ValidString(n) || strings.IndexFunc(n, unicode.IsControl) >= 0 {
		return "", apperr.Invalid("display_name contains invalid characters")
	}
	return n, nil
}

func validateIdentity(username, emailAddr, pw string, requirePassword bool) (string, error) {
	if err := nick.Validate(username); err != nil {
		return "", apperr.New(400, "invalid_username", err.Error())
	}
	addr := ""
	if emailAddr != "" || requirePassword {
		var err error
		if addr, err = NormalizeEmail(emailAddr); err != nil {
			return "", err
		}
	}
	if pw != "" || requirePassword {
		if err := password.CheckPolicy(pw, username, addr); err != nil {
			return "", apperr.New(400, "weak_password", err.Error())
		}
	}
	return addr, nil
}

func mapUserErr(err error) error {
	switch {
	case errors.Is(err, user.ErrUsernameTaken):
		return apperr.ErrUsernameTaken
	case errors.Is(err, user.ErrEmailTaken):
		return apperr.ErrEmailTaken
	}
	return err
}

// newEmailToken stores a hashed single-use token and returns the plaintext.
func (s *AccountService) newEmailToken(ctx context.Context, userID, purpose string, ttl time.Duration) (string, error) {
	raw := opaque.New(EmailTokenPrefix)
	now := s.now()
	err := s.EmailTokens.Create(ctx, &emailtoken.EmailToken{
		ID: ids.New(ids.EmailToken), UserID: userID, Purpose: purpose,
		TokenHash: opaque.Hash(raw), ExpiresAt: now.Add(ttl), CreatedAt: now,
	})
	return raw, err
}

func (s *AccountService) Register(ctx context.Context, in RegisterInput) (*RegisterResult, error) {
	if s.NickServ != nil {
		return s.registerNickServ(ctx, in)
	}
	u, sent, err := s.registerLocal(ctx, in)
	if err != nil {
		return nil, err
	}
	out := &RegisterResult{User: u}
	if sent {
		out.Verification = VerificationEmail
	}
	return out, nil
}

// checkRegistrationMode applies the registration setting.
func (s *AccountService) checkRegistrationMode(ctx context.Context, in RegisterInput) (settings.Settings, error) {
	st, err := s.Settings.Get(ctx)
	if err != nil {
		return st, err
	}
	switch st.Registration {
	case config.RegistrationClosed:
		s.Metrics.Registration(ctx, metrics.OutcomeRejected)
		return st, apperr.ErrRegistrationClosed
	case config.RegistrationInvite:
		if in.InviteCode == "" {
			s.Metrics.Registration(ctx, metrics.OutcomeRejected)
			return st, apperr.ErrInviteRequired
		}
	}
	return st, nil
}

// registerNickServ registers a NickServ account through the services. The
// invite is redeemed in the same transaction, so a refused registration
// doesn't use it up.
func (s *AccountService) registerNickServ(ctx context.Context, in RegisterInput) (*RegisterResult, error) {
	if !s.NickServ.Signup().Available {
		s.Metrics.Registration(ctx, metrics.OutcomeRejected)
		return nil, nsaccount.ErrSignupUnavailable.WithMessage(s.NickServ.Signup().Message)
	}
	st, err := s.checkRegistrationMode(ctx, in)
	if err != nil {
		return nil, err
	}
	if err := nick.Validate(in.Username); err != nil {
		s.Metrics.Registration(ctx, metrics.OutcomeRejected)
		return nil, apperr.New(400, "invalid_username", err.Error())
	}
	addr, err := NormalizeEmail(in.Email)
	if err != nil {
		s.Metrics.Registration(ctx, metrics.OutcomeRejected)
		return nil, err
	}
	var res *nsaccount.RegisterResult
	err = s.Tx.WithTx(ctx, func(ctx context.Context) error {
		if st.Registration == config.RegistrationInvite {
			if err := s.Invites.Redeem(ctx, in.InviteCode); err != nil {
				return err
			}
		}
		var err error
		res, err = s.NickServ.Register(ctx, nsaccount.RegisterInput{Username: in.Username, Email: addr, Password: in.Password})
		return err
	})
	if err != nil {
		if _, ok := apperr.As(err); ok {
			s.Metrics.Registration(ctx, metrics.OutcomeRejected)
		} else {
			s.Metrics.Registration(ctx, metrics.OutcomeError)
		}
		return nil, err
	}
	s.Metrics.Registration(ctx, metrics.OutcomeSuccess)
	s.Audit.Record(ctx, res.User.ID, audit.EventRegister, map[string]any{"method": nsaccount.Method})
	out := &RegisterResult{User: res.User, Message: res.Message}
	if res.VerificationRequired {
		out.Verification = VerificationNickServCode
	}
	return out, nil
}

func (s *AccountService) ConfirmRegistration(ctx context.Context, account, password, code string) error {
	if s.NickServ == nil {
		return apperr.ErrNotFound
	}
	return s.NickServ.ConfirmRegistration(ctx, account, password, code)
}

// registerLocal creates a local account; sent: a verification email was
// sent (not without a mail server).
func (s *AccountService) registerLocal(ctx context.Context, in RegisterInput) (*user.User, bool, error) {
	st, err := s.Settings.Get(ctx)
	if err != nil {
		return nil, false, err
	}
	switch st.Registration {
	case config.RegistrationClosed:
		s.Metrics.Registration(ctx, metrics.OutcomeRejected)
		return nil, false, apperr.ErrRegistrationClosed
	case config.RegistrationInvite:
		if in.InviteCode == "" {
			s.Metrics.Registration(ctx, metrics.OutcomeRejected)
			return nil, false, apperr.ErrInviteRequired
		}
	}
	addr, err := validateIdentity(in.Username, in.Email, in.Password, true)
	if err != nil {
		s.Metrics.Registration(ctx, metrics.OutcomeRejected)
		return nil, false, err
	}
	hash, err := s.Hasher.Hash(in.Password)
	if err != nil {
		return nil, false, err
	}
	now := s.now()
	u := &user.User{
		ID: ids.New(ids.User), Username: in.Username, UsernameFolded: nick.Fold(in.Username),
		Email: &addr, Role: user.RoleUser, CreatedAt: now, UpdatedAt: now,
	}
	var verifyToken string
	err = s.Tx.WithTx(ctx, func(ctx context.Context) error {
		if st.Registration == config.RegistrationInvite {
			if err := s.Invites.Redeem(ctx, in.InviteCode); err != nil {
				return err
			}
		}
		if err := s.Users.Create(ctx, u); err != nil {
			return mapUserErr(err)
		}
		if err := s.Credentials.Upsert(ctx, u.ID, hash); err != nil {
			return err
		}
		if !st.EmailConfigured {
			return nil // no mail server: nothing to verify with
		}
		verifyToken, err = s.newEmailToken(ctx, u.ID, emailtoken.PurposeVerifyEmail, s.Config.EmailVerifyTTL)
		return err
	})
	if err != nil {
		if _, ok := apperr.As(err); ok {
			s.Metrics.Registration(ctx, metrics.OutcomeRejected)
		} else {
			s.Metrics.Registration(ctx, metrics.OutcomeError)
		}
		return nil, false, err
	}
	if verifyToken != "" {
		s.Email.SendVerification(ctx, u, verifyToken, s.Config.EmailVerifyTTL, in.ReturnTo)
	}
	s.Metrics.Registration(ctx, metrics.OutcomeSuccess)
	s.Audit.Record(ctx, u.ID, audit.EventRegister, nil)
	return u, verifyToken != "", nil
}

// emailConfigured: a mail server is configured (settings say so).
func (s *AccountService) emailConfigured(ctx context.Context) (bool, error) {
	st, err := s.Settings.Get(ctx)
	return st.EmailConfigured, err
}

func (s *AccountService) CreateUser(ctx context.Context, actorID string, in CreateUserInput) (*user.User, error) {
	if s.NickServ != nil && in.Password != "" {
		// The account signs in with NickServ; it's linked on first sign-in.
		return nil, nsaccount.ErrPasswordManaged
	}
	addr, err := validateIdentity(in.Username, in.Email, in.Password, false)
	if err != nil {
		return nil, err
	}
	roleName := in.Role
	if roleName == "" {
		roleName = user.RoleUser
	}
	var roleID string
	switch roleName {
	case user.RoleUser:
	case user.RoleAdmin:
		roleID = role.AdminID
	case role.BuiltinOwner:
		roleID = role.OwnerID
	default:
		return nil, apperr.Invalid("role must be user, admin or owner")
	}
	hash := ""
	if in.Password != "" {
		if hash, err = s.Hasher.Hash(in.Password); err != nil {
			return nil, err
		}
	}
	now := s.now()
	u := &user.User{
		ID: ids.New(ids.User), Username: in.Username, UsernameFolded: nick.Fold(in.Username),
		Role: user.RoleUser, CreatedAt: now, UpdatedAt: now,
	}
	if addr != "" {
		u.Email = &addr
		if in.EmailVerified {
			u.EmailVerifiedAt = &now
		}
	}
	err = s.Tx.WithTx(ctx, func(ctx context.Context) error {
		if err := s.Users.Create(ctx, u); err != nil {
			return mapUserErr(err)
		}
		if hash != "" {
			if err := s.Credentials.Upsert(ctx, u.ID, hash); err != nil {
				return err
			}
		}
		if roleID == "" {
			return nil
		}
		var by *string
		if actorID != "" {
			by = &actorID
		}
		if err := s.Roles.AddUserRoles(ctx, u.ID, []string{roleID}, by, now); err != nil {
			return err
		}
		if err := s.Roles.SyncLegacyRole(ctx, []string{u.ID}); err != nil {
			return err
		}
		fresh, err := s.Users.FindByID(ctx, u.ID)
		if err != nil {
			return err
		}
		u = fresh
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.Audit.RecordTarget(ctx, actorID, u.ID, audit.EventAdminUserCreated, map[string]any{"user_id": u.ID, "role": roleName})
	return u, nil
}

// consume validates and uses a single-use email token inside a transaction.
func (s *AccountService) consume(ctx context.Context, raw, purpose string) (*emailtoken.EmailToken, error) {
	if raw == "" || len(raw) > 128 {
		return nil, apperr.ErrInvalidToken
	}
	t, err := s.EmailTokens.FindByHashForUpdate(ctx, opaque.Hash(raw), purpose)
	if errors.Is(err, repositories.ErrNotFound) {
		return nil, apperr.ErrInvalidToken
	}
	if err != nil {
		return nil, err
	}
	if t.UsedAt != nil || !s.now().Before(t.ExpiresAt) {
		return nil, apperr.ErrInvalidToken
	}
	return t, nil
}

func (s *AccountService) VerifyEmail(ctx context.Context, raw string) (*user.User, error) {
	var u *user.User
	err := s.Tx.WithTx(ctx, func(ctx context.Context) error {
		t, err := s.consume(ctx, raw, emailtoken.PurposeVerifyEmail)
		if err != nil {
			return err
		}
		now := s.now()
		if err := s.EmailTokens.ConsumeAllForUser(ctx, t.UserID, emailtoken.PurposeVerifyEmail, now); err != nil {
			return err
		}
		if u, err = s.Users.FindByID(ctx, t.UserID); err != nil {
			return err
		}
		if u.EmailVerifiedAt == nil {
			if err := s.Users.SetEmailVerified(ctx, u.ID, now); err != nil {
				return err
			}
			u.EmailVerifiedAt = &now
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.Audit.Record(ctx, u.ID, audit.EventEmailVerified, nil)
	return u, nil
}

func (s *AccountService) ResendVerification(ctx context.Context, userID, emailAddr, returnTo string) error {
	if s.NickServ != nil {
		return nil // the services verify emails
	}
	if ok, err := s.emailConfigured(ctx); err != nil {
		return err
	} else if !ok {
		return apperr.ErrEmailNotConfigured.WithMessage("this network can't send email, so there is nothing to verify: sign in without verifying")
	}
	var (
		u   *user.User
		err error
	)
	switch {
	case userID != "":
		u, err = s.Users.FindByID(ctx, userID)
	case emailAddr != "":
		addr, nerr := NormalizeEmail(emailAddr)
		if nerr != nil {
			return nerr
		}
		u, err = s.Users.FindByEmail(ctx, addr)
	default:
		return apperr.Invalid("email is required")
	}
	if errors.Is(err, repositories.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if u.EmailVerified() || u.Disabled() || u.Email == nil {
		return nil
	}
	tok, err := s.newEmailToken(ctx, u.ID, emailtoken.PurposeVerifyEmail, s.Config.EmailVerifyTTL)
	if err != nil {
		return err
	}
	s.Email.SendVerification(ctx, u, tok, s.Config.EmailVerifyTTL, returnTo)
	return nil
}

func (s *AccountService) ForgotPassword(ctx context.Context, emailAddr string) error {
	if s.NickServ != nil {
		return nsaccount.ErrPasswordManaged
	}
	if ok, err := s.emailConfigured(ctx); err != nil {
		return err
	} else if !ok {
		return apperr.ErrEmailNotConfigured.WithMessage("this network can't send email, so passwords can't be reset by email: ask an admin for a reset link")
	}
	addr, err := NormalizeEmail(emailAddr)
	if err != nil {
		return err // malformed input is safe to reject: says nothing about accounts
	}
	log := logger.FromCtx(ctx)
	u, err := s.Users.FindByEmail(ctx, addr)
	if err != nil {
		if !errors.Is(err, repositories.ErrNotFound) {
			log.Error().Err(err).Msg("forgot password lookup")
		}
		return nil
	}
	if u.Disabled() {
		return nil
	}
	// An account that signs in only through an identity provider has no
	// password here: point it there instead of creating one. The response
	// is the same either way.
	provs, err := s.ssoOnly(ctx, u.ID)
	if err != nil {
		log.Error().Err(err).Str("user_id", u.ID).Msg("forgot password sso lookup")
		return nil
	}
	if len(provs) > 0 {
		slugs := make([]string, 0, len(provs))
		for i, p := range provs {
			if i == maxSSOResetEmails {
				break
			}
			s.Email.SendSSOPasswordReset(ctx, u, p.DisplayName, p.ResetURL)
			slugs = append(slugs, p.Slug)
		}
		s.Audit.Record(ctx, u.ID, audit.EventPasswordResetSSO, map[string]any{"providers": slugs})
		return nil
	}
	var tok string
	err = s.Tx.WithTx(ctx, func(ctx context.Context) error {
		// One live reset link at a time.
		if err := s.EmailTokens.ConsumeAllForUser(ctx, u.ID, emailtoken.PurposeResetPassword, s.now()); err != nil {
			return err
		}
		var err error
		tok, err = s.newEmailToken(ctx, u.ID, emailtoken.PurposeResetPassword, s.Config.PasswordResetTTL)
		return err
	})
	if err != nil {
		log.Error().Err(err).Str("user_id", u.ID).Msg("forgot password token")
		return nil
	}
	// Sent to the address stored on the account, never one from the request.
	s.Email.SendPasswordReset(ctx, u, tok, s.Config.PasswordResetTTL)
	s.Audit.Record(ctx, u.ID, audit.EventPasswordResetRequest, nil)
	return nil
}

// adminTarget loads a user an admin wants to email (needEmail) or give a
// link to.
func (s *AccountService) adminTarget(ctx context.Context, userID string, needEmail bool) (*user.User, error) {
	u, err := s.Get(ctx, userID)
	if err != nil {
		return nil, err
	}
	if needEmail && u.Email == nil {
		return nil, apperr.ErrNoEmail
	}
	if u.Disabled() {
		return nil, apperr.ErrUserDisabled
	}
	return u, nil
}

func (s *AccountService) SendPasswordReset(ctx context.Context, userID string, setup bool) (string, error) {
	if s.NickServ != nil {
		return "", nsaccount.ErrPasswordManaged
	}
	if s.Federated != nil {
		if fed, err := s.Federated(ctx, userID); err != nil {
			return "", err
		} else if fed {
			return "", ErrFederatedAccount
		}
	}
	if provs, err := s.ssoOnly(ctx, userID); err != nil {
		return "", err
	} else if len(provs) > 0 {
		return "", ErrSSOAccount.WithMessage("this account signs in with " + providerNames(provs) +
			"; it has no password here: its password is reset at " + providerNames(provs))
	}
	emailOK, err := s.emailConfigured(ctx)
	if err != nil {
		return "", err
	}
	u, err := s.adminTarget(ctx, userID, emailOK)
	if err != nil {
		return "", err
	}
	ttl := s.Config.PasswordResetTTL
	if setup {
		ttl = s.Config.AccountSetupTTL
	}
	var tok string
	err = s.Tx.WithTx(ctx, func(ctx context.Context) error {
		if err := s.EmailTokens.ConsumeAllForUser(ctx, u.ID, emailtoken.PurposeResetPassword, s.now()); err != nil {
			return err
		}
		var err error
		tok, err = s.newEmailToken(ctx, u.ID, emailtoken.PurposeResetPassword, ttl)
		return err
	})
	if err != nil {
		return "", err
	}
	switch {
	case !emailOK:
		// No mail server: the admin hands the link over instead.
		return s.Email.ResetLink(tok), nil
	case setup:
		s.Email.SendAccountSetup(ctx, u, tok, ttl)
	default:
		s.Email.SendPasswordReset(ctx, u, tok, ttl)
	}
	return "", nil
}

func (s *AccountService) SendVerification(ctx context.Context, userID string) error {
	if s.NickServ != nil {
		return nsaccount.ErrPasswordManaged.WithMessage("emails are verified by NickServ on IRC")
	}
	if ok, err := s.emailConfigured(ctx); err != nil {
		return err
	} else if !ok {
		return apperr.ErrEmailNotConfigured.WithMessage("this network can't send email, so email verification is off: the account can sign in without it")
	}
	u, err := s.adminTarget(ctx, userID, true)
	if err != nil {
		return err
	}
	if u.EmailVerified() {
		return apperr.ErrAlreadyVerified
	}
	tok, err := s.newEmailToken(ctx, u.ID, emailtoken.PurposeVerifyEmail, s.Config.EmailVerifyTTL)
	if err != nil {
		return err
	}
	s.Email.SendVerification(ctx, u, tok, s.Config.EmailVerifyTTL, "")
	return nil
}

func (s *AccountService) ResetPassword(ctx context.Context, raw, newPassword string) error {
	if s.NickServ != nil {
		return nsaccount.ErrPasswordManaged
	}
	var u *user.User
	var revoked int64
	err := s.Tx.WithTx(ctx, func(ctx context.Context) error {
		t, err := s.consume(ctx, raw, emailtoken.PurposeResetPassword)
		if err != nil {
			return err
		}
		if u, err = s.Users.FindByID(ctx, t.UserID); err != nil {
			return err
		}
		if u.Disabled() {
			return apperr.ErrInvalidToken
		}
		// Policy failure rolls back, so the link still works for a second try.
		if err := password.CheckPolicy(newPassword, u.Username, u.EmailOrEmpty()); err != nil {
			return apperr.New(400, "weak_password", err.Error())
		}
		hash, err := s.Hasher.Hash(newPassword)
		if err != nil {
			return err
		}
		now := s.now()
		if err := s.Credentials.Upsert(ctx, u.ID, hash); err != nil {
			return err
		}
		if err := s.EmailTokens.ConsumeAllForUser(ctx, u.ID, emailtoken.PurposeResetPassword, now); err != nil {
			return err
		}
		// The link reached the stored address, which proves ownership.
		if u.EmailVerifiedAt == nil {
			if err := s.Users.SetEmailVerified(ctx, u.ID, now); err != nil {
				return err
			}
		}
		revoked, err = s.Sessions.RevokeAll(ctx, u.ID, "")
		return err
	})
	if err != nil {
		if _, ok := apperr.As(err); ok {
			s.Metrics.PasswordReset(ctx, metrics.OutcomeRejected)
		} else {
			s.Metrics.PasswordReset(ctx, metrics.OutcomeError)
		}
		return err
	}
	s.Metrics.PasswordReset(ctx, metrics.OutcomeSuccess)
	s.Audit.Record(ctx, u.ID, audit.EventPasswordReset, map[string]any{"sessions_revoked": revoked})
	return nil
}

func (s *AccountService) ChangePassword(ctx context.Context, userID, keepSessionID, current, newPassword string) error {
	if s.NickServ != nil {
		return nsaccount.ErrPasswordManaged
	}
	u, err := s.Users.FindByID(ctx, userID)
	if err != nil {
		return err
	}
	cred, err := s.Credentials.Get(ctx, userID)
	if errors.Is(err, repositories.ErrNotFound) {
		return apperr.ErrNoPassword
	}
	if err != nil {
		return err
	}
	if len(current) > 4*password.MaxLength {
		return ErrInvalidPassword
	}
	ok, _, err := s.Hasher.Verify(current, cred.Hash)
	if err != nil {
		return err
	}
	if !ok {
		return ErrInvalidPassword
	}
	if err := password.CheckPolicy(newPassword, u.Username, u.EmailOrEmpty()); err != nil {
		return apperr.New(400, "weak_password", err.Error())
	}
	hash, err := s.Hasher.Hash(newPassword)
	if err != nil {
		return err
	}
	var revoked int64
	err = s.Tx.WithTx(ctx, func(ctx context.Context) error {
		if err := s.Credentials.Upsert(ctx, userID, hash); err != nil {
			return err
		}
		revoked, err = s.Sessions.RevokeAll(ctx, userID, keepSessionID)
		return err
	})
	if err != nil {
		return err
	}
	s.Audit.Record(ctx, userID, audit.EventPasswordChanged, map[string]any{"sessions_revoked": revoked})
	return nil
}

func (s *AccountService) Get(ctx context.Context, userID string) (*user.User, error) {
	u, err := s.Users.FindByID(ctx, userID)
	if errors.Is(err, repositories.ErrNotFound) {
		return nil, apperr.ErrNotFound
	}
	return u, err
}

func (s *AccountService) UpdateProfile(ctx context.Context, userID string, displayName *string) (*user.User, error) {
	if displayName != nil {
		n, err := CleanDisplayName(*displayName)
		if err != nil {
			return nil, err
		}
		if err := s.Users.SetDisplayName(ctx, userID, n); err != nil {
			return nil, err
		}
	}
	return s.Get(ctx, userID)
}

func (s *AccountService) Cleanup(ctx context.Context) error {
	_, err := s.EmailTokens.DeleteExpiredBefore(ctx, s.now().Add(-7*24*time.Hour))
	return err
}
