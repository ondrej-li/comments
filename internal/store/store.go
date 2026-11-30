package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

var ErrNotFound = errors.New("comment not found or already published")

// Comment represents a stored blog comment.
type Comment struct {
	ID          string
	Site        string
	Post        string
	PostURL     string
	Lang        string
	Author      string
	EmailHash   string
	Body        string
	Status      string
	CreatedAt   time.Time
	PublishedAt time.Time
}

// Store persists comments in SQLite.
type Store struct {
	db *sql.DB
}

// Open opens (or creates) the SQLite database and applies schema migrations.
func Open(path string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// SQLite handles concurrent readers best with a single writer connection pool limit.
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
	status TEXT NOT NULL CHECK (status IN ('pending', 'published')),
	created_at INTEGER NOT NULL,
	published_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_comments_site_post_status
	ON comments (site, post, status, published_at);
CREATE INDEX IF NOT EXISTS idx_comments_pending_created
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
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
	`, c.ID, c.Site, c.Post, c.PostURL, c.Lang, c.Author, c.EmailHash, c.Body, c.CreatedAt.UTC().Unix())
	if err != nil {
		return fmt.Errorf("insert pending comment: %w", err)
	}
	return nil
}

// PublishPending atomically flips a pending comment to published (one-time use).
func (s *Store) PublishPending(ctx context.Context, id, site string, now time.Time) (Comment, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Comment{}, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		UPDATE comments
		SET status = 'published', published_at = ?
		WHERE id = ? AND site = ? AND status = 'pending'
	`, now.UTC().Unix(), id, site)
	if err != nil {
		return Comment{}, fmt.Errorf("update comment status: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Comment{}, err
	}
	if n == 0 {
		return Comment{}, ErrNotFound
	}

	var c Comment
	var createdUnix, publishedUnix int64
	err = tx.QueryRowContext(ctx, `
		SELECT id, site, post, post_url, lang, author, email_hash, body, status, created_at, published_at
		FROM comments
		WHERE id = ? AND site = ?
	`, id, site).Scan(
		&c.ID, &c.Site, &c.Post, &c.PostURL, &c.Lang,
		&c.Author, &c.EmailHash, &c.Body, &c.Status,
		&createdUnix, &publishedUnix,
	)
	if err != nil {
		return Comment{}, fmt.Errorf("load published comment: %w", err)
	}
	c.CreatedAt = time.Unix(createdUnix, 0).UTC()
	c.PublishedAt = time.Unix(publishedUnix, 0).UTC()

	if err := tx.Commit(); err != nil {
		return Comment{}, err
	}
	return c, nil
}

// ListPublished returns published comments for a given blog and article path, oldest first.
func (s *Store) ListPublished(ctx context.Context, site, post string, limit int) ([]Comment, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, site, post, post_url, lang, author, body, published_at
		FROM comments
		WHERE site = ? AND post = ? AND status = 'published'
		ORDER BY published_at ASC, id ASC
		LIMIT ?
	`, site, post, limit)
	if err != nil {
		return nil, fmt.Errorf("query published comments: %w", err)
	}
	defer rows.Close()

	out := make([]Comment, 0)
	for rows.Next() {
		var c Comment
		var pubUnix int64
		if err := rows.Scan(&c.ID, &c.Site, &c.Post, &c.PostURL, &c.Lang, &c.Author, &c.Body, &pubUnix); err != nil {
			return nil, err
		}
		c.Status = "published"
		c.PublishedAt = time.Unix(pubUnix, 0).UTC()
		out = append(out, c)
	}
	return out, rows.Err()
}

// PruneExpiredPending deletes unverified pending comments older than cutoff.
func (s *Store) PruneExpiredPending(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM comments
		WHERE status = 'pending' AND created_at < ?
	`, cutoff.UTC().Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
