// Package store keeps accounts, entries, history and settings in SQLite. Secrets are sealed
// with the secrets.Box before they reach the database and opened when read.
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	_ "modernc.org/sqlite"

	"pk95dyndns/internal/secrets"
)

// ErrNotFound is returned for an unknown id.
var ErrNotFound = errors.New("not found")

const dsnOptions = "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)" +
	"&_pragma=synchronous(NORMAL)&_txlock=immediate"

const schemaVersion = 1

const schema = `
CREATE TABLE IF NOT EXISTS accounts (
	id INTEGER PRIMARY KEY,
	name TEXT NOT NULL,
	provider TEXT NOT NULL,
	config TEXT NOT NULL DEFAULT '{}',
	secrets TEXT NOT NULL DEFAULT '',
	state TEXT NOT NULL DEFAULT 'ok',
	state_message TEXT NOT NULL DEFAULT '',
	state_at INTEGER NOT NULL DEFAULT 0,
	paused_until INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS accounts_name ON accounts(lower(name));
CREATE TABLE IF NOT EXISTS entries (
	id INTEGER PRIMARY KEY,
	hostname TEXT NOT NULL,
	account_id INTEGER NOT NULL REFERENCES accounts(id),
	ip_version TEXT NOT NULL,
	ipv6_mode TEXT NOT NULL DEFAULT 'host',
	ipv6_iid TEXT NOT NULL DEFAULT '',
	options TEXT NOT NULL DEFAULT '{}',
	enabled INTEGER NOT NULL DEFAULT 1,
	state TEXT NOT NULL DEFAULT 'pending',
	block_reason TEXT NOT NULL DEFAULT '',
	last_ipv4 TEXT NOT NULL DEFAULT '',
	last_ipv6 TEXT NOT NULL DEFAULT '',
	last_update_at INTEGER NOT NULL DEFAULT 0,
	last_attempt_at INTEGER NOT NULL DEFAULT 0,
	next_attempt_at INTEGER NOT NULL DEFAULT 0,
	fail_count INTEGER NOT NULL DEFAULT 0,
	last_error TEXT NOT NULL DEFAULT '',
	failed_notified INTEGER NOT NULL DEFAULT 0,
	failed_since INTEGER NOT NULL DEFAULT 0,
	force_update INTEGER NOT NULL DEFAULT 0,
	provider_state TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS entries_account ON entries(account_id);
CREATE TABLE IF NOT EXISTS history (
	id INTEGER PRIMARY KEY,
	at INTEGER NOT NULL,
	kind TEXT NOT NULL,
	entry_id INTEGER NOT NULL DEFAULT 0,
	hostname TEXT NOT NULL DEFAULT '',
	provider TEXT NOT NULL DEFAULT '',
	family TEXT NOT NULL DEFAULT '',
	old_ip TEXT NOT NULL DEFAULT '',
	new_ip TEXT NOT NULL DEFAULT '',
	trigger TEXT NOT NULL DEFAULT '',
	result TEXT NOT NULL DEFAULT '',
	code TEXT NOT NULL DEFAULT '',
	message TEXT NOT NULL DEFAULT '',
	duration_ms INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS history_entry ON history(entry_id, at);
CREATE INDEX IF NOT EXISTS history_at ON history(at);
CREATE TABLE IF NOT EXISTS kv (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
`

// Store is the database.
type Store struct {
	db  *sql.DB
	box *secrets.Box
}

// Open opens (and migrates) the database at path.
func Open(path string, box *secrets.Box) (*Store, error) {
	db, err := sql.Open("sqlite", path+"?"+dsnOptions)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite: one writer; the app is small enough for one connection
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	if _, err := db.Exec(fmt.Sprintf("PRAGMA user_version = %d", schemaVersion)); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db, box: box}, nil
}

// SetReadOnly makes every write fail, as on a full or read-only disk (tests).
func (s *Store) SetReadOnly(on bool) error {
	_, err := s.db.Exec(fmt.Sprintf("PRAGMA query_only = %t", on))
	return err
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Ping checks the database.
func (s *Store) Ping() error {
	var one int
	return s.db.QueryRow("SELECT 1").Scan(&one)
}

// Checkpoint writes the WAL into the main file (backup prepare).
func (s *Store) Checkpoint() error {
	_, err := s.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	return err
}

func (s *Store) sealMap(aad string, m map[string]string) (string, error) {
	if len(m) == 0 {
		return "", nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	return s.box.Seal(aad, b)
}

func (s *Store) openMap(aad, sealed string) (map[string]string, error) {
	plain, err := s.box.Open(aad, sealed)
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	if len(plain) > 0 {
		if err := json.Unmarshal(plain, &m); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func accountAAD(id int64) string { return "accounts:" + strconv.FormatInt(id, 10) + ":secrets" }
func entryAAD(id int64) string   { return "entries:" + strconv.FormatInt(id, 10) + ":provider_state" }

// ---------------------------------------------------------------- accounts

// Account is a provider login. Secrets are decrypted.
type Account struct {
	ID           int64
	Name         string
	Provider     string
	Config       map[string]string
	Secrets      map[string]string
	State        string // ok | auth_failed
	StateMessage string
	StateAt      int64
	PausedUntil  int64 // no requests before (after "abuse")
	CreatedAt    int64
	UpdatedAt    int64
	SecretsError bool // the secrets could not be decrypted (wrong key)
}

const accountCols = "id, name, provider, config, secrets, state, state_message, state_at, paused_until, created_at, updated_at"

func (s *Store) scanAccount(sc interface{ Scan(...any) error }) (*Account, error) {
	var a Account
	var cfg, sealed string
	if err := sc.Scan(&a.ID, &a.Name, &a.Provider, &cfg, &sealed, &a.State, &a.StateMessage, &a.StateAt,
		&a.PausedUntil, &a.CreatedAt, &a.UpdatedAt); err != nil {
		return nil, err
	}
	a.Config = map[string]string{}
	_ = json.Unmarshal([]byte(cfg), &a.Config)
	sec, err := s.openMap(accountAAD(a.ID), sealed)
	if err != nil {
		a.SecretsError = true
		sec = map[string]string{}
	}
	a.Secrets = sec
	return &a, nil
}

// Accounts returns all accounts ordered by name.
func (s *Store) Accounts() ([]*Account, error) {
	rows, err := s.db.Query("SELECT " + accountCols + " FROM accounts ORDER BY lower(name)")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Account
	for rows.Next() {
		a, err := s.scanAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Account returns one account.
func (s *Store) Account(id int64) (*Account, error) {
	a, err := s.scanAccount(s.db.QueryRow("SELECT "+accountCols+" FROM accounts WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return a, err
}

// AccountNameTaken reports whether another account has the name (case-insensitive).
func (s *Store) AccountNameTaken(name string, exceptID int64) (bool, error) {
	var n int
	err := s.db.QueryRow("SELECT count(*) FROM accounts WHERE lower(name) = lower(?) AND id != ?", name, exceptID).Scan(&n)
	return n > 0, err
}

// CreateAccount inserts a and sets its ID.
func (s *Store) CreateAccount(a *Account, now int64) error {
	cfg, _ := json.Marshal(nonNilS(a.Config))
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec("INSERT INTO accounts (name, provider, config, state, created_at, updated_at) VALUES (?, ?, ?, 'ok', ?, ?)",
		a.Name, a.Provider, string(cfg), now, now)
	if err != nil {
		return err
	}
	a.ID, _ = res.LastInsertId()
	sealed, err := s.sealMap(accountAAD(a.ID), a.Secrets)
	if err != nil {
		return err
	}
	if _, err := tx.Exec("UPDATE accounts SET secrets = ? WHERE id = ?", sealed, a.ID); err != nil {
		return err
	}
	a.State, a.CreatedAt, a.UpdatedAt = "ok", now, now
	return tx.Commit()
}

// SaveAccount writes all fields of a.
func (s *Store) SaveAccount(a *Account) error {
	cfg, _ := json.Marshal(nonNilS(a.Config))
	sealed, err := s.sealMap(accountAAD(a.ID), a.Secrets)
	if err != nil {
		return err
	}
	res, err := s.db.Exec(`UPDATE accounts SET name = ?, config = ?, secrets = ?, state = ?, state_message = ?,
		state_at = ?, paused_until = ?, updated_at = ? WHERE id = ?`,
		a.Name, string(cfg), sealed, a.State, a.StateMessage, a.StateAt, a.PausedUntil, a.UpdatedAt, a.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteAccount removes an account without entries.
func (s *Store) DeleteAccount(id int64) error {
	res, err := s.db.Exec("DELETE FROM accounts WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// EntryCounts returns the number of entries per account id.
func (s *Store) EntryCounts() (map[int64]int, error) {
	rows, err := s.db.Query("SELECT account_id, count(*) FROM entries GROUP BY account_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- entries

// Entry is one DNS name.
type Entry struct {
	ID             int64
	Hostname       string
	AccountID      int64
	IPVersion      string // ipv4 | ipv6 | both
	IPv6Mode       string // host | prefix
	IPv6IID        string
	Options        map[string]any
	Enabled        bool
	State          string // pending | ok | retrying | blocked | disabled
	BlockReason    string
	LastIPv4       string
	LastIPv6       string
	LastUpdateAt   int64
	LastAttemptAt  int64
	NextAttemptAt  int64
	FailCount      int
	LastError      string
	FailedNotified bool  // dyndns.update.failed was sent
	FailedSince    int64 // first failure of the current series
	ForceUpdate    bool  // the next attempt updates even without a change (manual/edit)
	ProviderState  map[string]string
	CreatedAt      int64
	UpdatedAt      int64
}

const entryCols = `id, hostname, account_id, ip_version, ipv6_mode, ipv6_iid, options, enabled, state, block_reason,
	last_ipv4, last_ipv6, last_update_at, last_attempt_at, next_attempt_at, fail_count, last_error,
	failed_notified, failed_since, force_update, provider_state, created_at, updated_at`

func (s *Store) scanEntry(sc interface{ Scan(...any) error }) (*Entry, error) {
	var e Entry
	var opts, sealed string
	if err := sc.Scan(&e.ID, &e.Hostname, &e.AccountID, &e.IPVersion, &e.IPv6Mode, &e.IPv6IID, &opts, &e.Enabled,
		&e.State, &e.BlockReason, &e.LastIPv4, &e.LastIPv6, &e.LastUpdateAt, &e.LastAttemptAt, &e.NextAttemptAt,
		&e.FailCount, &e.LastError, &e.FailedNotified, &e.FailedSince, &e.ForceUpdate, &sealed,
		&e.CreatedAt, &e.UpdatedAt); err != nil {
		return nil, err
	}
	e.Options = map[string]any{}
	_ = json.Unmarshal([]byte(opts), &e.Options)
	st, err := s.openMap(entryAAD(e.ID), sealed)
	if err != nil {
		st = map[string]string{} // provider state is a cache: start over
	}
	e.ProviderState = st
	return &e, nil
}

// EntryFilter selects entries.
type EntryFilter struct {
	AccountID int64
	State     string
}

// Entries returns the entries ordered by hostname.
func (s *Store) Entries(f EntryFilter) ([]*Entry, error) {
	q := "SELECT " + entryCols + " FROM entries WHERE 1=1"
	var args []any
	if f.AccountID > 0 {
		q += " AND account_id = ?"
		args = append(args, f.AccountID)
	}
	if f.State != "" {
		q += " AND state = ?"
		args = append(args, f.State)
	}
	rows, err := s.db.Query(q+" ORDER BY hostname, id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Entry
	for rows.Next() {
		e, err := s.scanEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Entry returns one entry.
func (s *Store) Entry(id int64) (*Entry, error) {
	e, err := s.scanEntry(s.db.QueryRow("SELECT "+entryCols+" FROM entries WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return e, err
}

// HostnameTaken reports whether another entry of the same provider has the hostname.
func (s *Store) HostnameTaken(provider, hostname string, exceptID int64) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM entries e JOIN accounts a ON a.id = e.account_id
		WHERE a.provider = ? AND e.hostname = ? AND e.id != ?`, provider, hostname, exceptID).Scan(&n)
	return n > 0, err
}

// CreateEntry inserts e and sets its ID.
func (s *Store) CreateEntry(e *Entry, now int64) error {
	e.CreatedAt, e.UpdatedAt = now, now
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec("INSERT INTO entries (hostname, account_id, ip_version, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
		e.Hostname, e.AccountID, e.IPVersion, now, now)
	if err != nil {
		return err
	}
	e.ID, _ = res.LastInsertId()
	if err := s.saveEntry(tx, e); err != nil {
		return err
	}
	return tx.Commit()
}

// SaveEntry writes all fields of e.
func (s *Store) SaveEntry(e *Entry) error {
	return s.saveEntry(s.db, e)
}

type execer interface {
	Exec(string, ...any) (sql.Result, error)
}

func (s *Store) saveEntry(x execer, e *Entry) error {
	opts, _ := json.Marshal(nonNilA(e.Options))
	sealed, err := s.sealMap(entryAAD(e.ID), e.ProviderState)
	if err != nil {
		return err
	}
	res, err := x.Exec(`UPDATE entries SET hostname = ?, account_id = ?, ip_version = ?, ipv6_mode = ?, ipv6_iid = ?,
		options = ?, enabled = ?, state = ?, block_reason = ?, last_ipv4 = ?, last_ipv6 = ?, last_update_at = ?,
		last_attempt_at = ?, next_attempt_at = ?, fail_count = ?, last_error = ?, failed_notified = ?, failed_since = ?,
		force_update = ?, provider_state = ?, updated_at = ? WHERE id = ?`,
		e.Hostname, e.AccountID, e.IPVersion, e.IPv6Mode, e.IPv6IID, string(opts), e.Enabled, e.State, e.BlockReason,
		e.LastIPv4, e.LastIPv6, e.LastUpdateAt, e.LastAttemptAt, e.NextAttemptAt, e.FailCount, e.LastError,
		e.FailedNotified, e.FailedSince, e.ForceUpdate, sealed, e.UpdatedAt, e.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SaveEntryRuntime writes only the fields the engine owns (state, backoff, last addresses,
// provider state) and only if the entry was not edited since it was read (updated_at
// unchanged). false: the entry changed or is gone; the engine drops its result.
func (s *Store) SaveEntryRuntime(e *Entry) (bool, error) {
	sealed, err := s.sealMap(entryAAD(e.ID), e.ProviderState)
	if err != nil {
		return false, err
	}
	res, err := s.db.Exec(`UPDATE entries SET state = ?, block_reason = ?, last_ipv4 = ?, last_ipv6 = ?,
		last_update_at = ?, last_attempt_at = ?, next_attempt_at = ?, fail_count = ?, last_error = ?,
		failed_notified = ?, failed_since = ?, force_update = ?, provider_state = ? WHERE id = ? AND updated_at = ?`,
		e.State, e.BlockReason, e.LastIPv4, e.LastIPv6, e.LastUpdateAt, e.LastAttemptAt, e.NextAttemptAt,
		e.FailCount, e.LastError, e.FailedNotified, e.FailedSince, e.ForceUpdate, sealed, e.ID, e.UpdatedAt)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// BlockAccountEntries marks every enabled entry of an account as blocked (bad credentials).
func (s *Store) BlockAccountEntries(accountID int64, reason, message string) (int, error) {
	res, err := s.db.Exec(`UPDATE entries SET state = 'blocked', block_reason = ?, last_error = ?, next_attempt_at = 0
		WHERE account_id = ? AND enabled = 1`, reason, message, accountID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// UnblockAccountEntries releases the entries an account's bad credentials had stopped
// (after the credentials were changed) and schedules an update for them.
func (s *Store) UnblockAccountEntries(accountID, now int64) error {
	_, err := s.db.Exec(`UPDATE entries SET state = 'pending', block_reason = '', last_error = '', fail_count = 0,
		next_attempt_at = 0, force_update = 1, failed_notified = 0, failed_since = 0,
		updated_at = max(updated_at + 1, ?) WHERE account_id = ? AND state = 'blocked' AND block_reason = 'badauth'`,
		now, accountID)
	return err
}

// SaveAccountRuntime writes the engine-owned account fields if the account was not edited
// since it was read.
func (s *Store) SaveAccountRuntime(a *Account) (bool, error) {
	res, err := s.db.Exec(`UPDATE accounts SET state = ?, state_message = ?, state_at = ?, paused_until = ?
		WHERE id = ? AND updated_at = ?`, a.State, a.StateMessage, a.StateAt, a.PausedUntil, a.ID, a.UpdatedAt)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// DeleteEntry removes an entry (its history stays).
func (s *Store) DeleteEntry(id int64) error {
	res, err := s.db.Exec("DELETE FROM entries WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------------------------------------------------------------- history

// HistoryItem is one row of the history.
type HistoryItem struct {
	ID         int64  `json:"id"`
	At         int64  `json:"at"`
	Kind       string `json:"kind"`
	EntryID    int64  `json:"entry_id"`
	Hostname   string `json:"hostname"`
	Provider   string `json:"provider"`
	Family     string `json:"family"`
	OldIP      string `json:"old_ip"`
	NewIP      string `json:"new_ip"`
	Trigger    string `json:"trigger"`
	Result     string `json:"result"`
	Code       string `json:"code"`
	Message    string `json:"message"`
	DurationMS int64  `json:"duration_ms"`
}

// AddHistory appends a row.
func (s *Store) AddHistory(h *HistoryItem) error {
	res, err := s.db.Exec(`INSERT INTO history (at, kind, entry_id, hostname, provider, family, old_ip, new_ip, trigger,
		result, code, message, duration_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		h.At, h.Kind, h.EntryID, h.Hostname, h.Provider, h.Family, h.OldIP, h.NewIP, h.Trigger, h.Result, h.Code,
		h.Message, h.DurationMS)
	if err != nil {
		return err
	}
	h.ID, _ = res.LastInsertId()
	return nil
}

// HistoryFilter selects history rows.
type HistoryFilter struct {
	Limit   int
	Before  int64
	EntryID int64
	Kind    string
	Result  string
}

// History returns rows newest first.
func (s *Store) History(f HistoryFilter) ([]HistoryItem, error) {
	q := `SELECT id, at, kind, entry_id, hostname, provider, family, old_ip, new_ip, trigger, result, code, message,
		duration_ms FROM history WHERE 1=1`
	var args []any
	if f.Before > 0 {
		q += " AND id < ?"
		args = append(args, f.Before)
	}
	if f.EntryID > 0 {
		q += " AND entry_id = ?"
		args = append(args, f.EntryID)
	}
	if f.Kind != "" {
		q += " AND kind = ?"
		args = append(args, f.Kind)
	}
	if f.Result != "" {
		q += " AND result = ?"
		args = append(args, f.Result)
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, f.Limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HistoryItem{}
	for rows.Next() {
		var h HistoryItem
		if err := rows.Scan(&h.ID, &h.At, &h.Kind, &h.EntryID, &h.Hostname, &h.Provider, &h.Family, &h.OldIP, &h.NewIP,
			&h.Trigger, &h.Result, &h.Code, &h.Message, &h.DurationMS); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// ClearHistory deletes all rows.
func (s *Store) ClearHistory() error {
	_, err := s.db.Exec("DELETE FROM history")
	return err
}

// PruneHistory deletes rows older than before and keeps at most maxRows.
func (s *Store) PruneHistory(before int64, maxRows int) error {
	if _, err := s.db.Exec("DELETE FROM history WHERE at < ?", before); err != nil {
		return err
	}
	_, err := s.db.Exec("DELETE FROM history WHERE id NOT IN (SELECT id FROM history ORDER BY id DESC LIMIT ?)", maxRows)
	return err
}

// CountUpdates returns the number of update requests for an entry since a time that count
// against the daily limit: all but the repeats of the same address (IsRepeat), which the engine
// limits itself.
func (s *Store) CountUpdates(entryID, since int64) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM history WHERE kind = 'update' AND entry_id = ? AND at >= ?
		AND NOT (trigger = 'forced' AND old_ip = new_ip)`, entryID, since).Scan(&n)
	return n, err
}

// IsRepeat reports whether an update sent an unchanged address without being asked to (the DNS
// check or the weekly refresh; trigger "forced").
func IsRepeat(h HistoryItem) bool { return h.Trigger == "forced" && h.OldIP == h.NewIP }

// UpdateStats returns successful and failed update requests since a time.
func (s *Store) UpdateStats(since int64) (ok, failed int, err error) {
	err = s.db.QueryRow(`SELECT coalesce(sum(result = 'ok'), 0), coalesce(sum(result != 'ok'), 0)
		FROM history WHERE kind = 'update' AND at >= ?`, since).Scan(&ok, &failed)
	return
}

// ---------------------------------------------------------------- key/value

// GetJSON reads a JSON value; false if the key does not exist.
func (s *Store) GetJSON(key string, v any) (bool, error) {
	var raw string
	err := s.db.QueryRow("SELECT value FROM kv WHERE key = ?", key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal([]byte(raw), v)
}

// SetJSON writes a JSON value.
func (s *Store) SetJSON(key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = s.db.Exec("INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", key, string(b))
	return err
}

// GetSecret reads a sealed value stored under key ("" if missing).
func (s *Store) GetSecret(key string) (string, error) {
	var sealed string
	if _, err := s.GetJSON("secret:"+key, &sealed); err != nil {
		return "", err
	}
	plain, err := s.box.Open("kv:"+key, sealed)
	return string(plain), err
}

// SetSecret seals and stores a value ("" removes it).
func (s *Store) SetSecret(key, value string) error {
	if value == "" {
		_, err := s.db.Exec("DELETE FROM kv WHERE key = ?", "secret:"+key)
		return err
	}
	sealed, err := s.box.Seal("kv:"+key, []byte(value))
	if err != nil {
		return err
	}
	return s.SetJSON("secret:"+key, sealed)
}

// RawDump returns every stored text column (tests: no secret in plain text).
func (s *Store) RawDump() (string, error) {
	var b strings.Builder
	for _, q := range []string{
		"SELECT name || config || secrets || state_message FROM accounts",
		"SELECT hostname || options || last_error || provider_state FROM entries",
		"SELECT message || code FROM history",
		"SELECT key || value FROM kv",
	} {
		rows, err := s.db.Query(q)
		if err != nil {
			return "", err
		}
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				rows.Close()
				return "", err
			}
			b.WriteString(v)
			b.WriteByte('\n')
		}
		rows.Close()
	}
	return b.String(), nil
}

func nonNilS(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

func nonNilA(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}
