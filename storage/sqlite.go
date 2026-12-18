package storage

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	cordn "github.com/Cordn-msg/cordn-go"
	_ "modernc.org/sqlite"
)

const MaxPendingJoinRequestsPerGroup = 100

var ErrTooManyJoinRequests = cordn.ErrTooManyJoinRequests
var memoryDatabaseID atomic.Uint64

// SQLite implements Cordn's five-table TypeScript/Rust schema. One connection
// and one mutex serialize write and read/decide/write operations on this host.
type SQLite struct {
	db *sql.DB
	mu sync.Mutex
}

type Synchronous string

const (
	Normal Synchronous = "NORMAL"
	Full   Synchronous = "FULL"
)

// Open uses a local SQLite file or :memory:. Only NORMAL and FULL are valid
// durability settings. The immediate transaction lock also protects cursor
// allocation if another process uses the same SQLite database.
func Open(path string, synchronous Synchronous) (*SQLite, error) {
	if synchronous != Normal && synchronous != Full {
		return nil, fmt.Errorf("invalid SQLite synchronous setting %q", synchronous)
	}
	if path == "" {
		return nil, errors.New("SQLite path must be explicit")
	}
	dsn, err := sqliteDSN(path, synchronous)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	store := &SQLite{db: db}
	if err := store.initialize(synchronous); err != nil {
		db.Close()
		return nil, err
	}
	return store, nil
}

func sqliteDSN(path string, syncMode Synchronous) (string, error) {
	// Keep connection-local pragmas in the DSN so they are restored whenever
	// database/sql replaces a pooled connection.
	params := url.Values{
		"_busy_timeout": {"5000"},
		"_foreign_keys": {"on"},
		"_journal_mode": {"WAL"},
		"_synchronous":  {string(syncMode)},
		"_txlock":       {"immediate"},
	}
	if path == ":memory:" {
		// Unique shared-cache URIs keep separate in-memory stores isolated.
		name := memoryDatabaseID.Add(1)
		params.Set("cache", "shared")
		params.Set("mode", "memory")
		return fmt.Sprintf("file:cordn-go-memory-%d?%s", name, params.Encode()), nil
	}
	absolutePath, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve SQLite path: %w", err)
	}
	u := url.URL{Scheme: "file", Path: absolutePath, RawQuery: params.Encode()}
	return u.String(), nil
}

func (s *SQLite) Close() error { return s.db.Close() }

func (s *SQLite) initialize(syncMode Synchronous) error {
	for _, pragma := range []string{
		"PRAGMA journal_mode = WAL",
		"PRAGMA foreign_keys = ON",
		"PRAGMA busy_timeout = 5000",
		"PRAGMA synchronous = " + string(syncMode),
	} {
		if _, err := s.db.Exec(pragma); err != nil {
			return fmt.Errorf("%s: %w", pragma, err)
		}
	}
	// Keep the initial welcomes definition before the migration: old databases
	// lack join_after_cursor and CREATE TABLE IF NOT EXISTS does not add it.
	const schema = `
CREATE TABLE IF NOT EXISTS key_packages (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	stable_pubkey TEXT NOT NULL,
	key_package_ref TEXT NOT NULL UNIQUE,
	key_package_bytes BLOB NOT NULL,
	is_last_resort INTEGER NOT NULL,
	published_at INTEGER NOT NULL,
	publication_event_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_key_packages_identity_order ON key_packages (stable_pubkey, id);
CREATE INDEX IF NOT EXISTS idx_key_packages_identity_last_resort_order ON key_packages (stable_pubkey, is_last_resort, id);
CREATE TABLE IF NOT EXISTS welcomes (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	target_stable_pubkey TEXT NOT NULL,
	key_package_reference TEXT NOT NULL,
	welcome_bytes BLOB NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_welcomes_target_order ON welcomes (target_stable_pubkey, id);
CREATE INDEX IF NOT EXISTS idx_welcomes_consumed_ref ON welcomes (target_stable_pubkey, key_package_reference, created_at);
CREATE TABLE IF NOT EXISTS join_requests (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	group_id TEXT NOT NULL,
	requester_stable_pubkey TEXT NOT NULL,
	key_package_ref TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_join_requests_group_order ON join_requests (group_id, id);
CREATE TABLE IF NOT EXISTS group_routing (
	group_id TEXT PRIMARY KEY,
	last_message_cursor INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS group_messages (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	cursor INTEGER NOT NULL,
	group_id TEXT NOT NULL,
	opaque_message BLOB NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_group_messages_group_cursor_unique ON group_messages (group_id, cursor);
DROP INDEX IF EXISTS idx_group_messages_group_cursor;
`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}
	if err := s.ensureColumn("welcomes", "join_after_cursor", "ALTER TABLE welcomes ADD COLUMN join_after_cursor INTEGER"); err != nil {
		return err
	}
	for _, old := range []struct{ table, column string }{
		{"group_messages", "ephemeral_sender_pubkey"},
		{"group_messages", "epoch"},
		{"group_routing", "latest_handshake_epoch"},
	} {
		if err := s.dropColumnIfPresent(old.table, old.column); err != nil {
			return err
		}
	}
	// The legacy group_messages.encrypted column is intentionally ignored, as
	// in cordn-rs. All reads use an explicit column list.
	return nil
}

func (s *SQLite) hasColumn(table, column string) (bool, error) {
	rows, err := s.db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var ordinal, notNull, primary int
		var name, dataType string
		var defaultValue sql.NullString
		if err := rows.Scan(&ordinal, &name, &dataType, &notNull, &defaultValue, &primary); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

func (s *SQLite) ensureColumn(table, column, ddl string) error {
	found, err := s.hasColumn(table, column)
	if err != nil || found {
		return err
	}
	_, err = s.db.Exec(ddl)
	return err
}

func (s *SQLite) dropColumnIfPresent(table, column string) error {
	found, err := s.hasColumn(table, column)
	if err != nil || !found {
		return err
	}
	_, err = s.db.Exec("ALTER TABLE " + table + " DROP COLUMN " + column)
	return err
}

type scanner interface{ Scan(...any) error }

func scanKeyPackage(row scanner) (cordn.KeyPackage, error) {
	var record cordn.KeyPackage
	var last int64
	var event string
	err := row.Scan(&record.Sequence, &record.StablePubkey, &record.Ref, &record.Bytes,
		&last, &record.PublishedAt, &event)
	if err != nil {
		return record, err
	}
	record.LastResort = last != 0
	if !json.Valid([]byte(event)) {
		return record, errors.New("corrupt publication_event_json")
	}
	record.PublicationEvent = []byte(event)
	return record, nil
}

func scanKeyPackageMetadata(row scanner) (cordn.KeyPackageMetadata, error) {
	var record cordn.KeyPackageMetadata
	var last int64
	err := row.Scan(&record.Sequence, &record.StablePubkey, &record.Ref, &last, &record.PublishedAt)
	record.LastResort = last != 0
	return record, err
}

const keyColumns = "id, stable_pubkey, key_package_ref, key_package_bytes, is_last_resort, published_at, publication_event_json"
const keyMetadataColumns = "id, stable_pubkey, key_package_ref, is_last_resort, published_at"

func (s *SQLite) PublishKeyPackage(record cordn.KeyPackage) (cordn.KeyPackage, error) {
	if !json.Valid(record.PublicationEvent) {
		return record, errors.New("publication event must be JSON")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`INSERT INTO key_packages
(stable_pubkey, key_package_ref, key_package_bytes, is_last_resort, published_at, publication_event_json)
VALUES (?, ?, ?, ?, ?, ?)`, record.StablePubkey, record.Ref, record.Bytes, record.LastResort,
		record.PublishedAt, string(record.PublicationEvent))
	if err != nil {
		return record, err
	}
	record.Sequence, err = res.LastInsertId()
	return record, err
}

func (s *SQLite) ListKeyPackages(pubkey string) ([]cordn.KeyPackage, error) {
	return s.listPackages(" WHERE stable_pubkey = ? ORDER BY id ASC", pubkey)
}

// ListAllKeyPackages reads the metadata projection used by kp_list. It does
// not load key-package bytes or parse publication-event JSON.
func (s *SQLite) ListAllKeyPackages(identities []string) ([]cordn.KeyPackageMetadata, error) {
	query := "SELECT " + keyMetadataColumns + " FROM key_packages"
	args := make([]any, 0, len(identities))
	if identities != nil {
		if len(identities) == 0 {
			return []cordn.KeyPackageMetadata{}, nil
		}
		query += " WHERE stable_pubkey IN (" + strings.TrimSuffix(strings.Repeat("?,", len(identities)), ",") + ")"
		for _, identity := range identities {
			args = append(args, identity)
		}
	}
	return s.listPackageMetadata(query+" ORDER BY id ASC", args...)
}

// ListKeyPackagesPage reads only metadata, preserving insertion or bounded
// newest-first order without allowing removed rows to shift continuation positions.
func (s *SQLite) ListKeyPackagesPage(after, before int64, identities []string, limit int, descending bool) ([]cordn.KeyPackageMetadata, error) {
	if limit < 0 {
		return nil, errors.New("negative page limit")
	}
	query := " WHERE id > ? AND id < ?"
	args := []any{after, before}
	if identities != nil {
		if len(identities) == 0 {
			return []cordn.KeyPackageMetadata{}, nil
		}
		query += " AND stable_pubkey IN (" + strings.TrimSuffix(strings.Repeat("?,", len(identities)), ",") + ")"
		for _, id := range identities {
			args = append(args, id)
		}
	}
	if descending {
		query += " ORDER BY id DESC"
	} else {
		query += " ORDER BY id ASC"
	}
	args = append(args, limit)
	return s.listPackageMetadata("SELECT "+keyMetadataColumns+" FROM key_packages"+query+" LIMIT ?", args...)
}

func (s *SQLite) LastKeyPackageSequence() (int64, error) {
	var seq int64
	err := s.db.QueryRow("SELECT COALESCE(MAX(id), 0) FROM key_packages").Scan(&seq)
	return seq, err
}

func (s *SQLite) listPackages(where string, args ...any) ([]cordn.KeyPackage, error) {
	rows, err := s.db.Query("SELECT "+keyColumns+" FROM key_packages"+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := make([]cordn.KeyPackage, 0)
	for rows.Next() {
		record, err := scanKeyPackage(rows)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func (s *SQLite) listPackageMetadata(query string, args ...any) ([]cordn.KeyPackageMetadata, error) {
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := make([]cordn.KeyPackageMetadata, 0)
	for rows.Next() {
		record, err := scanKeyPackageMetadata(rows)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func queryPackage(tx *sql.Tx, where string, id string) (*cordn.KeyPackage, error) {
	record, err := scanKeyPackage(tx.QueryRow("SELECT "+keyColumns+" FROM key_packages "+where, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &record, nil
}

func (s *SQLite) GetKeyPackage(ref string) (*cordn.KeyPackage, error) {
	record, err := scanKeyPackage(s.db.QueryRow("SELECT "+keyColumns+" FROM key_packages WHERE key_package_ref = ? LIMIT 1", ref))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &record, nil
}

func (s *SQLite) RemoveKeyPackage(ref string) (*cordn.KeyPackage, error) {
	return s.takePackage(ref, false)
}

func (s *SQLite) ConsumeKeyPackage(id string) (*cordn.KeyPackage, error) {
	return s.takePackage(id, true)
}

func (s *SQLite) takePackage(id string, consume bool) (*cordn.KeyPackage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	record, err := queryPackage(tx, "WHERE key_package_ref = ? LIMIT 1", id)
	if err != nil {
		return nil, err
	}
	if record == nil && consume {
		record, err = queryPackage(tx, `WHERE stable_pubkey = ?
ORDER BY is_last_resort ASC,
CASE WHEN is_last_resort = 0 THEN id END ASC,
CASE WHEN is_last_resort = 1 THEN id END DESC LIMIT 1`, id)
		if err != nil {
			return nil, err
		}
	}
	if record != nil && (!consume || !record.LastResort) {
		if _, err := tx.Exec("DELETE FROM key_packages WHERE key_package_ref = ?", record.Ref); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return record, nil
}

func scanWelcome(row scanner) (cordn.Welcome, error) {
	var record cordn.Welcome
	var cursor sql.NullInt64
	err := row.Scan(&record.Sequence, &record.TargetPubkey, &record.KeyPackageRef,
		&record.Bytes, &record.CreatedAt, &cursor)
	if cursor.Valid {
		record.JoinAfterCursor = &cursor.Int64
	}
	return record, err
}

func (s *SQLite) StoreWelcome(record cordn.Welcome) (cordn.Welcome, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	result, err := s.db.Exec(`INSERT INTO welcomes (target_stable_pubkey, key_package_reference,
welcome_bytes, created_at, join_after_cursor) VALUES (?, ?, ?, ?, ?)`,
		record.TargetPubkey, record.KeyPackageRef, record.Bytes, record.CreatedAt, record.JoinAfterCursor)
	if err != nil {
		return record, err
	}
	record.Sequence, err = result.LastInsertId()
	return record, err
}

// FetchWelcomes retires only explicitly acknowledged records for this target.
// Reading without acknowledgements never deletes records.
func (s *SQLite) FetchWelcomes(target string, consumed []cordn.WelcomeRef) ([]cordn.Welcome, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	for _, ref := range consumed {
		if _, err := tx.Exec(`DELETE FROM welcomes WHERE target_stable_pubkey = ?
AND key_package_reference = ? AND created_at = ?`, target, ref.KeyPackageRef, ref.CreatedAt); err != nil {
			return nil, err
		}
	}
	rows, err := tx.Query(`SELECT id, target_stable_pubkey, key_package_reference, welcome_bytes,
created_at, join_after_cursor FROM welcomes WHERE target_stable_pubkey = ? ORDER BY id ASC`, target)
	if err != nil {
		return nil, err
	}
	records := make([]cordn.Welcome, 0)
	for rows.Next() {
		record, err := scanWelcome(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		records = append(records, record)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	return records, tx.Commit()
}

func (s *SQLite) AckWelcomes(target string, consumed []cordn.WelcomeRef) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, ref := range consumed {
		if _, err := tx.Exec(`DELETE FROM welcomes WHERE target_stable_pubkey = ?
AND key_package_reference = ? AND created_at = ?`, target, ref.KeyPackageRef, ref.CreatedAt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLite) ListWelcomesPage(target string, after, before int64, limit int) ([]cordn.Welcome, error) {
	if limit < 0 {
		return nil, errors.New("negative page limit")
	}
	rows, err := s.db.Query(`SELECT id, target_stable_pubkey, key_package_reference, welcome_bytes,
created_at, join_after_cursor FROM welcomes WHERE target_stable_pubkey = ?
AND id > ? AND id < ? ORDER BY id ASC LIMIT ?`, target, after, before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := make([]cordn.Welcome, 0)
	for rows.Next() {
		record, err := scanWelcome(rows)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func (s *SQLite) LastWelcomeSequence(target string) (int64, error) {
	var seq int64
	err := s.db.QueryRow("SELECT COALESCE(MAX(id), 0) FROM welcomes WHERE target_stable_pubkey = ?", target).Scan(&seq)
	return seq, err
}

func scanJoinRequest(row scanner) (cordn.JoinRequest, error) {
	var record cordn.JoinRequest
	err := row.Scan(&record.Sequence, &record.GroupID, &record.RequesterPubkey,
		&record.KeyPackageRef, &record.CreatedAt)
	return record, err
}

func (s *SQLite) StoreJoinRequest(record cordn.JoinRequest) (cordn.JoinRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return record, err
	}
	defer tx.Rollback()
	err = tx.QueryRow(`SELECT id FROM join_requests WHERE group_id = ?
AND requester_stable_pubkey = ? LIMIT 1`, record.GroupID, record.RequesterPubkey).Scan(&record.Sequence)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return record, err
	}
	if err == nil {
		_, err = tx.Exec(`UPDATE join_requests SET key_package_ref = ?, created_at = ?
WHERE group_id = ? AND requester_stable_pubkey = ?`,
			record.KeyPackageRef, record.CreatedAt, record.GroupID, record.RequesterPubkey)
	} else {
		var count int
		if err := tx.QueryRow("SELECT COUNT(*) FROM join_requests WHERE group_id = ?", record.GroupID).Scan(&count); err != nil {
			return record, err
		}
		if count >= MaxPendingJoinRequestsPerGroup {
			return record, ErrTooManyJoinRequests
		}
		var result sql.Result
		result, err = tx.Exec(`INSERT INTO join_requests
(group_id, requester_stable_pubkey, key_package_ref, created_at) VALUES (?, ?, ?, ?)`,
			record.GroupID, record.RequesterPubkey, record.KeyPackageRef, record.CreatedAt)
		if err == nil {
			record.Sequence, err = result.LastInsertId()
		}
	}
	if err != nil {
		return record, err
	}
	return record, tx.Commit()
}

func (s *SQLite) FetchJoinRequests(group string, consumed []cordn.JoinRequestRef) ([]cordn.JoinRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	for _, ref := range consumed {
		if _, err := tx.Exec(`DELETE FROM join_requests WHERE group_id = ?
AND requester_stable_pubkey = ? AND created_at = ?`, group, ref.RequesterPubkey, ref.CreatedAt); err != nil {
			return nil, err
		}
	}
	rows, err := tx.Query(`SELECT id, group_id, requester_stable_pubkey, key_package_ref, created_at
FROM join_requests WHERE group_id = ? ORDER BY id ASC`, group)
	if err != nil {
		return nil, err
	}
	records := make([]cordn.JoinRequest, 0)
	for rows.Next() {
		record, err := scanJoinRequest(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		records = append(records, record)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	return records, tx.Commit()
}

func (s *SQLite) FetchManyJoinRequests(groups []string, consumed []cordn.JoinRequestWithGroupRef) ([]cordn.JoinRequest, error) {
	if len(groups) == 0 {
		return []cordn.JoinRequest{}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	requestedGroups := make(map[string]struct{}, len(groups))
	for _, group := range groups {
		requestedGroups[group] = struct{}{}
	}
	for _, ref := range consumed {
		if _, requested := requestedGroups[ref.GroupID]; !requested {
			continue
		}
		if _, err := tx.Exec(`DELETE FROM join_requests WHERE group_id = ?
AND requester_stable_pubkey = ? AND created_at = ?`, ref.GroupID, ref.RequesterPubkey, ref.CreatedAt); err != nil {
			return nil, err
		}
	}
	records := make([]cordn.JoinRequest, 0)
	for _, group := range groups {
		rows, err := tx.Query(`SELECT id, group_id, requester_stable_pubkey, key_package_ref, created_at
FROM join_requests WHERE group_id = ? ORDER BY id ASC`, group)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			record, err := scanJoinRequest(rows)
			if err != nil {
				rows.Close()
				return nil, err
			}
			records = append(records, record)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return records, tx.Commit()
}

func (s *SQLite) AckJoinRequests(group string, consumed []cordn.JoinRequestRef) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, ref := range consumed {
		if _, err := tx.Exec(`DELETE FROM join_requests WHERE group_id = ?
AND requester_stable_pubkey = ? AND created_at = ?`, group, ref.RequesterPubkey, ref.CreatedAt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLite) ListJoinRequestsPage(group string, after, before int64, limit int) ([]cordn.JoinRequest, error) {
	if limit < 0 {
		return nil, errors.New("negative page limit")
	}
	rows, err := s.db.Query(`SELECT id, group_id, requester_stable_pubkey, key_package_ref, created_at
FROM join_requests WHERE group_id = ? AND id > ? AND id < ? ORDER BY id ASC LIMIT ?`,
		group, after, before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := make([]cordn.JoinRequest, 0)
	for rows.Next() {
		record, err := scanJoinRequest(rows)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func (s *SQLite) LastJoinRequestSequence(group string) (int64, error) {
	var seq int64
	err := s.db.QueryRow("SELECT COALESCE(MAX(id), 0) FROM join_requests WHERE group_id = ?", group).Scan(&seq)
	return seq, err
}

func (s *SQLite) AppendGroupMessage(group string, bytes []byte, createdAt int64) (cordn.GroupMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return cordn.GroupMessage{}, err
	}
	defer tx.Rollback()
	var last int64
	err = tx.QueryRow("SELECT last_message_cursor FROM group_routing WHERE group_id = ?", group).Scan(&last)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return cordn.GroupMessage{}, err
	}
	if last == math.MaxInt64 {
		return cordn.GroupMessage{}, errors.New("Unable to allocate per-group message cursor")
	}
	cursor := last + 1
	if _, err := tx.Exec(`INSERT INTO group_messages
(cursor, group_id, opaque_message, created_at) VALUES (?, ?, ?, ?)`, cursor, group, bytes, createdAt); err != nil {
		return cordn.GroupMessage{}, err
	}
	if _, err := tx.Exec(`INSERT INTO group_routing (group_id, last_message_cursor) VALUES (?, ?)
ON CONFLICT(group_id) DO UPDATE SET last_message_cursor = excluded.last_message_cursor`, group, cursor); err != nil {
		return cordn.GroupMessage{}, err
	}
	if err := tx.Commit(); err != nil {
		return cordn.GroupMessage{}, err
	}
	return cordn.GroupMessage{Cursor: cursor, GroupID: group, Bytes: bytesCopy(bytes), CreatedAt: createdAt}, nil
}

func bytesCopy(bytes []byte) []byte { return append([]byte(nil), bytes...) }

func (s *SQLite) LastGroupCursor(group string) (int64, error) {
	var cursor int64
	err := s.db.QueryRow("SELECT last_message_cursor FROM group_routing WHERE group_id = ?", group).Scan(&cursor)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return cursor, err
}

func (s *SQLite) FetchGroupMessages(group string, after int64) ([]cordn.GroupMessage, error) {
	rows, err := s.db.Query(`SELECT cursor, group_id, opaque_message, created_at
FROM group_messages WHERE group_id = ? AND cursor > ? ORDER BY cursor ASC`, group, after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := make([]cordn.GroupMessage, 0)
	for rows.Next() {
		var record cordn.GroupMessage
		if err := rows.Scan(&record.Cursor, &record.GroupID, &record.Bytes, &record.CreatedAt); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func (s *SQLite) FetchGroupMessagesLimit(group string, after int64, limit int) ([]cordn.GroupMessage, error) {
	if limit < 0 {
		return nil, errors.New("negative message limit")
	}
	rows, err := s.db.Query(`SELECT cursor, group_id, opaque_message, created_at
FROM group_messages WHERE group_id = ? AND cursor > ? ORDER BY cursor ASC LIMIT ?`,
		group, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := make([]cordn.GroupMessage, 0)
	for rows.Next() {
		var record cordn.GroupMessage
		if err := rows.Scan(&record.Cursor, &record.GroupID, &record.Bytes, &record.CreatedAt); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

// ListGroupMessagesPage applies an exclusive high-water cursor; it does not
// reinterpret after as a table-global ID.
func (s *SQLite) ListGroupMessagesPage(group string, after, before int64, limit int) ([]cordn.GroupMessage, error) {
	if limit < 0 {
		return nil, errors.New("negative page limit")
	}
	rows, err := s.db.Query(`SELECT cursor, group_id, opaque_message, created_at FROM group_messages
WHERE group_id = ? AND cursor > ? AND cursor < ? ORDER BY cursor ASC LIMIT ?`,
		group, after, before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := make([]cordn.GroupMessage, 0)
	for rows.Next() {
		var record cordn.GroupMessage
		if err := rows.Scan(&record.Cursor, &record.GroupID, &record.Bytes, &record.CreatedAt); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

// DeleteExpired never removes group messages. A nonpositive threshold disables
// welcome/join-request retention cleanup, matching the Rust coordinator.
func (s *SQLite) DeleteExpired(threshold int64) (welcomes, joins int64, err error) {
	if threshold <= 0 {
		return 0, 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	w, err := tx.Exec("DELETE FROM welcomes WHERE created_at < ?", threshold)
	if err != nil {
		return 0, 0, err
	}
	j, err := tx.Exec("DELETE FROM join_requests WHERE created_at < ?", threshold)
	if err != nil {
		return 0, 0, err
	}
	welcomes, err = w.RowsAffected()
	if err != nil {
		return 0, 0, err
	}
	joins, err = j.RowsAffected()
	if err != nil {
		return 0, 0, err
	}
	return welcomes, joins, tx.Commit()
}

// Version identifies the SQLite engine linked by the pinned Go driver.
func (s *SQLite) Version() (string, error) {
	var version string
	err := s.db.QueryRow("SELECT sqlite_version()").Scan(&version)
	return strings.TrimSpace(version), err
}

var _ cordn.Storage = (*SQLite)(nil)
