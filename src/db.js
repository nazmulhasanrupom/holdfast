import { chmodSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

// Append only. The position in this list is the schema version (PRAGMA user_version).
export const migrations = [
  `CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
   CREATE TABLE users (
     id INTEGER PRIMARY KEY,
     username TEXT NOT NULL UNIQUE,
     password_hash TEXT NOT NULL,
     created_at INTEGER NOT NULL
   );
   CREATE TABLE sessions (
     token_hash TEXT PRIMARY KEY,
     user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     created_at INTEGER NOT NULL,
     expires_at INTEGER NOT NULL
   );`,
  // AUTOINCREMENT: the id of a deleted server is never given to another one.
  `CREATE TABLE servers (
     id INTEGER PRIMARY KEY AUTOINCREMENT,
     name TEXT NOT NULL UNIQUE COLLATE NOCASE,
     host TEXT NOT NULL,
     port INTEGER NOT NULL,
     username TEXT NOT NULL,
     auth_type TEXT NOT NULL CHECK (auth_type IN ('password', 'key')),
     secret_enc TEXT NOT NULL,
     host_key TEXT,
     info TEXT,
     info_state TEXT NOT NULL DEFAULT 'pending' CHECK (info_state IN ('pending', 'running', 'ready', 'error')),
     info_error TEXT,
     info_at INTEGER,
     created_at INTEGER NOT NULL
   );`,
  `CREATE TABLE drive_connections (
     server_id INTEGER PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
     state TEXT NOT NULL CHECK (state IN ('connected', 'expired')),
     account_id TEXT NOT NULL,
     account_email TEXT NOT NULL,
     refresh_token_enc TEXT,
     folder_id TEXT,
     folder_name TEXT,
     connected_at INTEGER NOT NULL,
     error TEXT
   );
   CREATE TABLE connect_links (
     id INTEGER PRIMARY KEY,
     server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
     token_hash TEXT NOT NULL UNIQUE,
     token_enc TEXT NOT NULL,
     created_at INTEGER NOT NULL,
     expires_at INTEGER NOT NULL,
     used_at INTEGER
   );
   CREATE TABLE oauth_states (
     state_hash TEXT PRIMARY KEY,
     link_id INTEGER NOT NULL REFERENCES connect_links(id) ON DELETE CASCADE,
     verifier_enc TEXT NOT NULL,
     browser_hash TEXT NOT NULL,
     expires_at INTEGER NOT NULL
   );`,
  `CREATE TABLE backup_settings (
     server_id INTEGER PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
     selection TEXT NOT NULL,
     schedule TEXT
   );
   CREATE TABLE backups (
     id INTEGER PRIMARY KEY AUTOINCREMENT,
     server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
     "trigger" TEXT NOT NULL CHECK ("trigger" IN ('manual', 'schedule')),
     state TEXT NOT NULL CHECK (state IN ('queued', 'running', 'done', 'partial', 'failed')),
     target TEXT NOT NULL CHECK (target IN ('drive', 'disk')),
     file_name TEXT NOT NULL,
     drive_file_id TEXT,
     account_id TEXT,
     size INTEGER,
     problems TEXT,
     error TEXT,
     created_at INTEGER NOT NULL,
     started_at INTEGER,
     finished_at INTEGER
   );
   CREATE INDEX backups_server ON backups (server_id, id);`,
  // contents: what really went into the archive, as JSON. Null for older backups.
  `ALTER TABLE backups ADD COLUMN contents TEXT;
   CREATE TABLE restores (
     id INTEGER PRIMARY KEY AUTOINCREMENT,
     server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
     backup_id INTEGER REFERENCES backups(id) ON DELETE SET NULL,
     backup_name TEXT NOT NULL,
     mode TEXT NOT NULL CHECK (mode IN ('inplace', 'folder')),
     target_folder TEXT,
     items TEXT NOT NULL,
     state TEXT NOT NULL CHECK (state IN ('queued', 'running', 'done', 'partial', 'failed')),
     problems TEXT,
     error TEXT,
     created_at INTEGER NOT NULL,
     started_at INTEGER,
     finished_at INTEGER
   );
   CREATE INDEX restores_server ON restores (server_id, id);`,
  // A new table, because a CHECK cannot be changed: imported backups have their own trigger.
  // The ids and their counter are kept, so restores still point at the right rows.
  `CREATE TABLE new_backups (
     id INTEGER PRIMARY KEY AUTOINCREMENT,
     server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
     "trigger" TEXT NOT NULL CHECK ("trigger" IN ('manual', 'schedule', 'import')),
     state TEXT NOT NULL CHECK (state IN ('queued', 'running', 'done', 'partial', 'failed')),
     target TEXT NOT NULL CHECK (target IN ('drive', 'disk')),
     file_name TEXT NOT NULL,
     drive_file_id TEXT,
     account_id TEXT,
     size INTEGER,
     problems TEXT,
     error TEXT,
     created_at INTEGER NOT NULL,
     started_at INTEGER,
     finished_at INTEGER,
     contents TEXT,
     manifest TEXT
   );
   INSERT INTO new_backups (id, server_id, "trigger", state, target, file_name, drive_file_id, account_id, size,
       problems, error, created_at, started_at, finished_at, contents)
     SELECT id, server_id, "trigger", state, target, file_name, drive_file_id, account_id, size,
       problems, error, created_at, started_at, finished_at, contents FROM backups;
   INSERT INTO sqlite_sequence (name, seq)
     SELECT 'new_backups', 0 WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'new_backups');
   UPDATE sqlite_sequence SET seq = max(seq, coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'backups'), 0))
     WHERE name = 'new_backups';
   DROP TABLE backups;
   ALTER TABLE new_backups RENAME TO backups;
   CREATE INDEX backups_server ON backups (server_id, id);`,
  // Rebuilt for the same reason: the mode 'smart', and notes about a restore.
  `CREATE TABLE new_restores (
     id INTEGER PRIMARY KEY AUTOINCREMENT,
     server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
     backup_id INTEGER REFERENCES backups(id) ON DELETE SET NULL,
     backup_name TEXT NOT NULL,
     mode TEXT NOT NULL CHECK (mode IN ('inplace', 'folder', 'smart')),
     target_folder TEXT,
     items TEXT NOT NULL,
     state TEXT NOT NULL CHECK (state IN ('queued', 'running', 'done', 'partial', 'failed')),
     problems TEXT,
     error TEXT,
     created_at INTEGER NOT NULL,
     started_at INTEGER,
     finished_at INTEGER,
     notes TEXT
   );
   INSERT INTO new_restores (id, server_id, backup_id, backup_name, mode, target_folder, items, state,
       problems, error, created_at, started_at, finished_at)
     SELECT id, server_id, backup_id, backup_name, mode, target_folder, items, state,
       problems, error, created_at, started_at, finished_at FROM restores;
   INSERT INTO sqlite_sequence (name, seq)
     SELECT 'new_restores', 0 WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'new_restores');
   UPDATE sqlite_sequence SET seq = max(seq, coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'restores'), 0))
     WHERE name = 'new_restores';
   DROP TABLE restores;
   ALTER TABLE new_restores RENAME TO restores;
   CREATE INDEX restores_server ON restores (server_id, id);`,
  // How many old backups to keep. No row means the default: on. A server that has backups
  // already is set to off, so that nothing is deleted without being asked for.
  `CREATE TABLE retention (
     server_id INTEGER PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
     enabled INTEGER NOT NULL,
     keep INTEGER NOT NULL
   );
   INSERT INTO retention (server_id, enabled, keep) SELECT DISTINCT server_id, 0, 7 FROM backups;`,
  // Rebuilt for the trigger 'safety': the backup that a restore makes first. The ids and their
  // counter are kept, and a restore remembers its safety backup.
  `CREATE TABLE new_backups (
     id INTEGER PRIMARY KEY AUTOINCREMENT,
     server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
     "trigger" TEXT NOT NULL CHECK ("trigger" IN ('manual', 'schedule', 'import', 'safety')),
     state TEXT NOT NULL CHECK (state IN ('queued', 'running', 'done', 'partial', 'failed')),
     target TEXT NOT NULL CHECK (target IN ('drive', 'disk')),
     file_name TEXT NOT NULL,
     drive_file_id TEXT,
     account_id TEXT,
     size INTEGER,
     problems TEXT,
     error TEXT,
     created_at INTEGER NOT NULL,
     started_at INTEGER,
     finished_at INTEGER,
     contents TEXT,
     manifest TEXT
   );
   INSERT INTO new_backups (id, server_id, "trigger", state, target, file_name, drive_file_id, account_id, size,
       problems, error, created_at, started_at, finished_at, contents, manifest)
     SELECT id, server_id, "trigger", state, target, file_name, drive_file_id, account_id, size,
       problems, error, created_at, started_at, finished_at, contents, manifest FROM backups;
   INSERT INTO sqlite_sequence (name, seq)
     SELECT 'new_backups', 0 WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'new_backups');
   UPDATE sqlite_sequence SET seq = max(seq, coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'backups'), 0))
     WHERE name = 'new_backups';
   DROP TABLE backups;
   ALTER TABLE new_backups RENAME TO backups;
   CREATE INDEX backups_server ON backups (server_id, id);
   ALTER TABLE restores ADD COLUMN safety_backup_id INTEGER REFERENCES backups(id) ON DELETE SET NULL;`,
  // Locked backups: size is of the stored file, plain_size of the archive inside it.
  `ALTER TABLE backups ADD COLUMN locked INTEGER NOT NULL DEFAULT 0;
   ALTER TABLE backups ADD COLUMN plain_size INTEGER;
   CREATE TABLE backup_passwords (
     id INTEGER PRIMARY KEY,
     secret TEXT NOT NULL,
     current INTEGER NOT NULL DEFAULT 0,
     created_at INTEGER NOT NULL
   );`,
  // Messages: the admin's one Google account for email, its sign-ins, and what waits to be sent.
  // Its own table of states, so a sign-in for messages can never finish a Drive link.
  `CREATE TABLE mail_connection (
     id INTEGER PRIMARY KEY CHECK (id = 1),
     state TEXT NOT NULL CHECK (state IN ('connected', 'expired')),
     email TEXT NOT NULL,
     refresh_token_enc TEXT,
     error TEXT,
     connected_at INTEGER NOT NULL
   );
   CREATE TABLE mail_states (
     state_hash TEXT PRIMARY KEY,
     user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     verifier_enc TEXT NOT NULL,
     browser_hash TEXT NOT NULL,
     expires_at INTEGER NOT NULL
   );
   CREATE TABLE outbox (
     id INTEGER PRIMARY KEY AUTOINCREMENT,
     dedupe_key TEXT,
     recipient TEXT NOT NULL,
     subject TEXT NOT NULL,
     body TEXT NOT NULL,
     state TEXT NOT NULL CHECK (state IN ('open', 'sent', 'failed')),
     attempts INTEGER NOT NULL DEFAULT 0,
     next_at INTEGER NOT NULL,
     error TEXT,
     created_at INTEGER NOT NULL
   );`,
  // Security check: what is checked, each run, its tools and what they found (evidence encrypted).
  `CREATE TABLE scan_targets (
     id INTEGER PRIMARY KEY AUTOINCREMENT,
     server_id INTEGER REFERENCES servers(id) ON DELETE CASCADE,
     url TEXT,
     host TEXT NOT NULL,
     name TEXT NOT NULL,
     options TEXT NOT NULL,
     attested_by TEXT,
     attested_at INTEGER,
     schedule TEXT,
     created_at INTEGER NOT NULL
   );
   CREATE TABLE scans (
     id INTEGER PRIMARY KEY AUTOINCREMENT,
     target_id INTEGER NOT NULL REFERENCES scan_targets(id) ON DELETE CASCADE,
     state TEXT NOT NULL CHECK (state IN ('queued', 'running', 'done', 'partial', 'failed', 'cancelled')),
     "trigger" TEXT NOT NULL CHECK ("trigger" IN ('manual', 'schedule')),
     scope TEXT NOT NULL,
     score_number INTEGER,
     score_grade TEXT,
     counts TEXT,
     started_at INTEGER,
     finished_at INTEGER,
     error TEXT,
     created_by TEXT
   );
   CREATE TABLE scan_tools (
     id INTEGER PRIMARY KEY,
     scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
     tool TEXT NOT NULL,
     state TEXT NOT NULL,
     started_at INTEGER,
     finished_at INTEGER,
     summary TEXT,
     error TEXT
   );
   CREATE TABLE findings (
     id INTEGER PRIMARY KEY,
     scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
     tool TEXT NOT NULL,
     category TEXT NOT NULL,
     severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
     title TEXT NOT NULL,
     where_at TEXT,
     evidence_enc TEXT,
     why TEXT,
     fix TEXT,
     cve TEXT,
     dedupe_key TEXT
   );
   CREATE INDEX scan_targets_server ON scan_targets (server_id);
   CREATE INDEX scans_target ON scans (target_id, id);
   CREATE INDEX scan_tools_scan ON scan_tools (scan_id);
   CREATE INDEX findings_scan ON findings (scan_id);`,
  // Database logins the admin saved, and what each backup was asked to hold (for a retry).
  `CREATE TABLE database_logins (
     server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
     database_id TEXT NOT NULL,
     username TEXT NOT NULL,
     secret_enc TEXT NOT NULL,
     updated_at INTEGER NOT NULL,
     PRIMARY KEY (server_id, database_id)
   );
   ALTER TABLE backups ADD COLUMN selection TEXT;
   ALTER TABLE backups ADD COLUMN parent_id INTEGER REFERENCES backups(id) ON DELETE SET NULL;`,
  // 1: a part that Retry made. It stays 1 when the first backup is deleted and parent_id is cleared.
  `ALTER TABLE backups ADD COLUMN part INTEGER NOT NULL DEFAULT 0;`,
  // The databases of sites on shared hosting. db_name is null while the login is read from
  // wp-config.php in the folder; a typed one has its name here and its login in database_logins.
  `CREATE TABLE site_databases (
     server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
     database_id TEXT NOT NULL,
     folder TEXT,
     db_name TEXT,
     host TEXT,
     port INTEGER,
     socket TEXT,
     PRIMARY KEY (server_id, database_id)
   );`,
  // What a tool did not look at: a JSON list of sentences, shown under "Not checked".
  'ALTER TABLE scan_tools ADD COLUMN missed TEXT;',
  // The administrators of each WordPress site as of its last complete check. known is 0 until the
  // admin says that the account is theirs; since is 'new' or 'promoted'. No mail address is kept.
  `CREATE TABLE wp_admin_lists (
     server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
     folder TEXT NOT NULL,
     checked_at INTEGER NOT NULL,
     PRIMARY KEY (server_id, folder)
   );
   CREATE TABLE wp_admins (
     server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
     folder TEXT NOT NULL,
     user_id INTEGER NOT NULL,
     login_hash TEXT NOT NULL,
     name TEXT NOT NULL,
     registered TEXT NOT NULL,
     first_seen INTEGER NOT NULL,
     since TEXT,
     known INTEGER NOT NULL,
     PRIMARY KEY (server_id, folder, user_id)
   );`,
  // What came back whole (NULL: not known, a row from before), and the first restore of a retry.
  `ALTER TABLE restores ADD COLUMN finished TEXT;
   ALTER TABLE restores ADD COLUMN retry_of INTEGER REFERENCES restores(id) ON DELETE SET NULL;`,
];

export function openDb(dataDir) {
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  try {
    chmodSync(dataDir, 0o700);
  } catch (error) {
    console.warn(`Could not restrict the data folder: ${error.message}`);
  }
  const db = new DatabaseSync(path.join(dataDir, 'app.db'));
  db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');
  migrate(db);
  return db;
}

export function transaction(db, work) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = work();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}

function migrate(db) {
  const { user_version: version } = db.prepare('PRAGMA user_version').get();
  if (version >= migrations.length) return;
  // Off while tables are rebuilt: dropping one would otherwise clear what points at it.
  db.exec('PRAGMA foreign_keys = OFF');
  try {
    for (let next = version; next < migrations.length; next += 1) {
      transaction(db, () => {
        db.exec(migrations[next]);
        if (db.prepare('PRAGMA foreign_key_check').get()) throw new Error(`Migration ${next + 1} broke a reference`);
        db.exec(`PRAGMA user_version = ${next + 1}`);
      });
    }
  } finally {
    db.exec('PRAGMA foreign_keys = ON');
  }
}

export function getSetting(db, key) {
  return db.prepare('SELECT value FROM settings WHERE key = ?').get(key)?.value ?? null;
}

export function setSetting(db, key, value) {
  db.prepare(
    'INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value',
  ).run(key, value);
}
