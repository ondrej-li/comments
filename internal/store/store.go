package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const (
	StatusPending   = "pending"
	StatusVerified  = "verified"
	StatusPublished = "published"
	StatusRejected  = "rejected"
	StatusEscalated = "escalated"
)

var ErrNotFound = errors.New("comment not found or already processed")

// Comment represents a stored blog comment across its full lifecycle.
type Comment struct {
	ID               string
	Site             string
	Post             string
	PostURL          string
	Lang             string
	Author           string
	EmailHash        string
	Body             string
	Status           string
	CreatedAt        time.Time
	VerifiedAt       time.Time
	ModeratedAt      time.Time
	PublishedAt      time.Time
	ModerationReason string
}

// Store persists comments in SQLite.
type Store struct {
	db *sql.DB
}

// Open opens (or creates) the SQLite database for read-write use and applies schema migrations.
func Open(path string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// OpenReadOnly opens an existing SQLite database in read-only mode (for build-time static exports).
func OpenReadOnly(path string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(5000)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite read-only: %w", err)
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite read-only: %w", err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	const schema = `
CREATE TABLE IF NOT EXISTS comments (
	id TEXT PRIMARY KEY,
	site TEXT NOT NULL,
	post TEXT NOT NULL,
	post_url TEXT NOT NULL,
	lang TEXT NOT NULL DEFAULT 'en',
	author TEXT NOT NULL,
	email_hash TEXT NOT NULL,
	body TEXT NOT NULL,
	status TEXT NOT NULL CHECK (status IN ('pending', 'verified', 'published', 'rejected', 'escalated')),
	created_at INTEGER NOT NULL,
	verified_at INTEGER,
	moderated_at INTEGER,
	published_at INTEGER,
	moderation_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_comments_site_post_status
	ON comments (site, post, status, published_at);
CREATE INDEX IF NOT EXISTS idx_comments_status_created
	ON comments (status, created_at);
`
	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("migrate schema: %w", err)
	}
	return nil
}

// CreatePending inserts a new unverified comment.
func (s *Store) CreatePending(ctx context.Context, c Comment) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO comments (id, site, post, post_url, lang, author, email_hash, body, status, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, c.ID, c.Site, c.Post, c.PostURL, c.Lang, c.Author, c.EmailHash, c.Body, StatusPending, c.CreatedAt.UTC().Unix())
	if err != nil {
		return fmt.Errorf("insert pending comment: %w", err)
	}
	return nil
}

// VerifyPending atomically flips a pending comment to verified (one-time use) so it enters moderation.
func (s *Store) VerifyPending(ctx context.Context, id, site string, now time.Time) (Comment, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Comment{}, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		UPDATE comments
		SET status = ?, verified_at = ?
		WHERE id = ? AND site = ? AND status = ?
	`, StatusVerified, now.UTC().Unix(), id, site, StatusPending)
	if err != nil {
		return Comment{}, fmt.Errorf("mark comment verified: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Comment{}, err
	}
	if n == 0 {
		return Comment{}, ErrNotFound
	}

	c, err := scanCommentRow(tx.QueryRowContext(ctx, selectCols+` WHERE id = ? AND site = ?`, id, site))
	if err != nil {
		return Comment{}, fmt.Errorf("load verified comment: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Comment{}, err
	}
	return c, nil
}

// ListVerified returns email-verified comments awaiting automated moderation, oldest first.
func (s *Store) ListVerified(ctx context.Context, limit int) ([]Comment, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, selectCols+`
		WHERE status = ?
		ORDER BY verified_at ASC, created_at ASC, id ASC
		LIMIT ?
	`, StatusVerified, limit)
	if err != nil {
		return nil, fmt.Errorf("query verified comments: %w", err)
	}
	defer rows.Close()

	var out []Comment
	for rows.Next() {
		c, err := scanCommentRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ApplyModeration transitions a comment to published, rejected, or escalated.
// allowedFrom restricts valid source statuses (e.g. verified -> published, or published -> rejected for hide).
func (s *Store) ApplyModeration(ctx context.Context, id, site, newStatus, reason string, now time.Time, allowedFrom ...string) (Comment, error) {
	if len(allowedFrom) == 0 {
		allowedFrom = []string{StatusVerified, StatusEscalated}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Comment{}, err
	}
	defer func() { _ = tx.Rollback() }()

	placeholders := make([]string, len(allowedFrom))
	args := make([]any, 0, 5+len(allowedFrom))
	var pubAt any
	if newStatus == StatusPublished {
		pubAt = now.UTC().Unix()
	}
	args = append(args, newStatus, now.UTC().Unix(), pubAt, reason, id, site)
	for i, st := range allowedFrom {
		placeholders[i] = "?"
		args = append(args, st)
	}

	query := `
		UPDATE comments
		SET status = ?, moderated_at = ?, published_at = COALESCE(?, published_at), moderation_reason = ?
		WHERE id = ? AND site = ? AND status IN (` + strings.Join(placeholders, ",") + `)`

	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return Comment{}, fmt.Errorf("apply moderation: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Comment{}, err
	}
	if n == 0 {
		return Comment{}, ErrNotFound
	}

	c, err := scanCommentRow(tx.QueryRowContext(ctx, selectCols+` WHERE id = ? AND site = ?`, id, site))
	if err != nil {
		return Comment{}, fmt.Errorf("load moderated comment: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Comment{}, err
	}
	return c, nil
}

// ExportPublishedBySite returns all published comments for a blog grouped by post path,
// plus the maximum published/moderated unix timestamp (changes on publish OR hide).
func (s *Store) ExportPublishedBySite(ctx context.Context, site string) (map[string][]Comment, int64, error) {
	rows, err := s.db.QueryContext(ctx, selectCols+`
		WHERE site = ? AND status = ?
		ORDER BY published_at ASC, id ASC
	`, site, StatusPublished)
	if err != nil {
		return nil, 0, fmt.Errorf("export published comments: %w", err)
	}
	defer rows.Close()

	byPost := make(map[string][]Comment)
	for rows.Next() {
		c, err := scanCommentRows(rows)
		if err != nil {
			return nil, 0, err
		}
		byPost[c.Post] = append(byPost[c.Post], c)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	var rev sql.NullInt64
	err = s.db.QueryRowContext(ctx, `
		SELECT MAX(COALESCE(moderated_at, published_at, 0))
		FROM comments
		WHERE site = ? AND status IN (?, ?)
	`, site, StatusPublished, StatusRejected).Scan(&rev)
	if err != nil {
		return nil, 0, fmt.Errorf("query site revision: %w", err)
	}
	return byPost, rev.Int64, nil
}

// PruneExpiredPending deletes unverified pending comments older than cutoff.
func (s *Store) PruneExpiredPending(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM comments
		WHERE status = ? AND created_at < ?
	`, StatusPending, cutoff.UTC().Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

const selectCols = `
	SELECT id, site, post, post_url, lang, author, email_hash, body, status,
	       created_at, verified_at, moderated_at, published_at, moderation_reason
	FROM comments`

type scanner interface {
	Scan(dest ...any) error
}

func scanComment(sc scanner) (Comment, error) {
	var c Comment
	var createdUnix int64
	var verifiedUnix, moderatedUnix, publishedUnix sql.NullInt64
	if err := sc.Scan(
		&c.ID, &c.Site, &c.Post, &c.PostURL, &c.Lang,
		&c.Author, &c.EmailHash, &c.Body, &c.Status,
		&createdUnix, &verifiedUnix, &moderatedUnix, &publishedUnix, &c.ModerationReason,
	); err != nil {
		return Comment{}, err
	}
	c.CreatedAt = time.Unix(createdUnix, 0).UTC()
	if verifiedUnix.Valid {
		c.VerifiedAt = time.Unix(verifiedUnix.Int64, 0).UTC()
	}
	if moderatedUnix.Valid {
		c.ModeratedAt = time.Unix(moderatedUnix.Int64, 0).UTC()
	}
	if publishedUnix.Valid {
		c.PublishedAt = time.Unix(publishedUnix.Int64, 0).UTC()
	}
	return c, nil
}

func scanCommentRow(row *sql.Row) (Comment, error) {
	return scanComment(row)
}

func scanCommentRows(rows *sql.Rows) (Comment, error) {
	return scanComment(rows)
}
