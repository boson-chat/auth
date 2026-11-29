// Package accountmove is the repository for account moves
// (docs/federation.md#account-moves): account_moves (this server is the old
// one: the account moved away) and account_move_imports (this server is the
// new one: a move into an account here).
package accountmove

import (
	"context"
	"database/sql/driver"
	"fmt"
	"time"

	"github.com/boson-chat/auth/internal/db"
	"github.com/boson-chat/auth/internal/db/repositories"
	"gorm.io/gorm/clause"
)

// What the user chose for the old account (account_moves.old_account).
const (
	OldAccountKeep    = "keep"
	OldAccountPointer = "pointer"
	OldAccountDelete  = "delete"
)

// Import kinds and statuses.
const (
	KindTransfer     = "transfer"
	KindFile         = "file"
	StatusPending    = "pending"
	StatusCompleted  = "completed"
	ConstraintTicket = "account_move_imports_ticket_hash_key"
)

// RawJSON is a jsonb column holding a JSON document as is.
type RawJSON []byte

func (j RawJSON) Value() (driver.Value, error) {
	if len(j) == 0 {
		return nil, nil
	}
	return string(j), nil
}

func (j *RawJSON) Scan(src any) error {
	switch v := src.(type) {
	case nil:
		*j = nil
	case []byte:
		*j = append(RawJSON(nil), v...)
	case string:
		*j = RawJSON(v)
	default:
		return fmt.Errorf("RawJSON: cannot scan %T", src)
	}
	return nil
}

// Move: the account user_id moved to MovedTo.
type Move struct {
	UserID       string `gorm:"primaryKey"`
	MovedTo      string
	TargetDomain string
	TargetIssuer string
	OldAccount   string
	DeleteAfter  *time.Time
	MovedAt      time.Time
	UpdatedAt    time.Time
}

func (Move) TableName() string { return "account_moves" }

// Import: a move into account user_id.
type Import struct {
	ID             string `gorm:"primaryKey"`
	UserID         string
	Kind           string
	Status         string
	SourceDomain   string
	TicketHash     *string
	SourceIssuer   *string
	SourceSubject  *string
	SourceIdentity *string
	Data           RawJSON
	CreatedAt      time.Time
	ExpiresAt      time.Time
	CompletedAt    *time.Time
}

func (Import) TableName() string { return "account_move_imports" }

type AccountMoveRepositoryImpl interface {
	GetMove(ctx context.Context, userID string) (*Move, error)
	// SaveMove inserts or replaces userID's move.
	SaveMove(ctx context.Context, m *Move) error
	DeleteMove(ctx context.Context, userID string) error
	// MovesByUsernames maps folded usernames to the moves of their accounts
	// (accounts that didn't move are absent).
	MovesByUsernames(ctx context.Context, folded []string) (map[string]*Move, error)
	// DeleteDueAccounts deletes the accounts whose users chose "delete"
	// once delete_after has passed, returning their ids. The users rows go
	// (and with them everything that references them); the IRC feed gets a
	// "deleted" entry from the users trigger.
	DeleteDueAccounts(ctx context.Context, now time.Time) ([]string, error)

	CreateImport(ctx context.Context, i *Import) error
	GetImport(ctx context.Context, id string) (*Import, error)
	// PendingByTicketForUpdate locks the pending transfer whose ticket
	// hashes to hash. Call inside WithTx.
	PendingByTicketForUpdate(ctx context.Context, hash string) (*Import, error)
	// Complete marks a pending import completed with its data.
	Complete(ctx context.Context, id string, source Source, data RawJSON, at time.Time) error
	// LatestCompleted is userID's newest completed import.
	LatestCompleted(ctx context.Context, userID string) (*Import, error)
	// CountPending counts userID's pending transfers that haven't expired.
	CountPending(ctx context.Context, userID string, now time.Time) (int64, error)
	// PruneImports deletes pending imports that expired before before and
	// completed ones created before keepCompleted.
	PruneImports(ctx context.Context, before, keepCompleted time.Time) (int64, error)
}

// Source is where an import came from.
type Source struct {
	Issuer, Subject, Identity string
}

type AccountMoveRepository struct {
	db *db.DB
}

func NewAccountMoveRepository(d *db.DB) AccountMoveRepositoryImpl {
	return &AccountMoveRepository{db: d}
}

func (r *AccountMoveRepository) GetMove(ctx context.Context, userID string) (*Move, error) {
	if userID == "" {
		return nil, repositories.ErrNotFound
	}
	var m Move
	if err := r.db.Conn(ctx).Where("user_id = ?", userID).First(&m).Error; err != nil {
		return nil, repositories.NotFound(err)
	}
	return &m, nil
}

func (r *AccountMoveRepository) SaveMove(ctx context.Context, m *Move) error {
	return r.db.Conn(ctx).Clauses(clause.OnConflict{UpdateAll: true}).Create(m).Error
}

func (r *AccountMoveRepository) DeleteMove(ctx context.Context, userID string) error {
	return r.db.Conn(ctx).Where("user_id = ?", userID).Delete(&Move{}).Error
}

func (r *AccountMoveRepository) MovesByUsernames(ctx context.Context, folded []string) (map[string]*Move, error) {
	out := map[string]*Move{}
	if len(folded) == 0 {
		return out, nil
	}
	var rows []struct {
		Move           `gorm:"embedded"`
		UsernameFolded string
	}
	err := r.db.Conn(ctx).Table("account_moves AS m").Select("m.*, u.username_folded").
		Joins("JOIN users u ON u.id = m.user_id").Where("u.username_folded IN ?", folded).Scan(&rows).Error
	if err != nil {
		return nil, err
	}
	for i := range rows {
		m := rows[i].Move
		out[rows[i].UsernameFolded] = &m
	}
	return out, nil
}

func (r *AccountMoveRepository) DeleteDueAccounts(ctx context.Context, now time.Time) ([]string, error) {
	var ids []string
	err := r.db.Conn(ctx).Raw(`DELETE FROM users WHERE id IN (
	SELECT user_id FROM account_moves WHERE old_account = 'delete' AND delete_after <= ? ORDER BY user_id LIMIT 100
) RETURNING id`, now).Scan(&ids).Error
	return ids, err
}

func (r *AccountMoveRepository) CreateImport(ctx context.Context, i *Import) error {
	return r.db.Conn(ctx).Create(i).Error
}

func (r *AccountMoveRepository) GetImport(ctx context.Context, id string) (*Import, error) {
	if id == "" {
		return nil, repositories.ErrNotFound
	}
	var i Import
	if err := r.db.Conn(ctx).Where("id = ?", id).First(&i).Error; err != nil {
		return nil, repositories.NotFound(err)
	}
	return &i, nil
}

func (r *AccountMoveRepository) PendingByTicketForUpdate(ctx context.Context, hash string) (*Import, error) {
	var i Import
	err := r.db.Conn(ctx).Clauses(clause.Locking{Strength: "UPDATE"}).
		Where("ticket_hash = ? AND status = ?", hash, StatusPending).First(&i).Error
	if err != nil {
		return nil, repositories.NotFound(err)
	}
	return &i, nil
}

func (r *AccountMoveRepository) Complete(ctx context.Context, id string, s Source, data RawJSON, at time.Time) error {
	res := r.db.Conn(ctx).Model(&Import{}).Where("id = ? AND status = ?", id, StatusPending).Updates(map[string]any{
		"status": StatusCompleted, "source_issuer": s.Issuer, "source_subject": s.Subject, "source_identity": s.Identity,
		"data": data, "completed_at": at,
	})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return repositories.ErrNotFound
	}
	return nil
}

func (r *AccountMoveRepository) LatestCompleted(ctx context.Context, userID string) (*Import, error) {
	var i Import
	err := r.db.Conn(ctx).Where("user_id = ? AND status = ?", userID, StatusCompleted).
		Order("completed_at DESC, id DESC").First(&i).Error
	if err != nil {
		return nil, repositories.NotFound(err)
	}
	return &i, nil
}

func (r *AccountMoveRepository) CountPending(ctx context.Context, userID string, now time.Time) (int64, error) {
	var n int64
	err := r.db.Conn(ctx).Model(&Import{}).Where("user_id = ? AND status = ? AND expires_at > ?", userID, StatusPending, now).Count(&n).Error
	return n, err
}

func (r *AccountMoveRepository) PruneImports(ctx context.Context, before, keepCompleted time.Time) (int64, error) {
	res := r.db.Conn(ctx).Where("(status = ? AND expires_at < ?) OR (status = ? AND created_at < ?)",
		StatusPending, before, StatusCompleted, keepCompleted).Delete(&Import{})
	return res.RowsAffected, res.Error
}
