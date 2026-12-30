const Database = require('./sqlite');
const path = require('path');
const fs = require('fs');

const dataDir = path.join(__dirname, 'data');
if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true });

// DB_FILE lets the smoke test point at a throwaway database instead of the
// real one. Everything else uses the default.
const dbFile = path.join(dataDir, process.env.DB_FILE || 'app.db');

function openDatabase() {
  const handle = new Database(dbFile);
  handle.pragma('journal_mode = WAL');
  handle.pragma('foreign_keys = ON');
  handle.pragma('secure_delete = ON'); // overwrite deleted data instead of leaving it in the file
  return handle;
}

let db = openDatabase();

// ============================================================================
// OLD DATABASES
// ============================================================================
// Before the security work every table held plaintext. Such a file is never
// opened for use: it is refused with instructions, or set aside when it holds
// no customers or bookings.
const userColumns = db.prepare('PRAGMA table_info(users)').all().map((c) => c.name);
if (userColumns.includes('email')) {
  const customers = db.prepare("SELECT COUNT(*) AS c FROM users WHERE role <> 'admin'").get().c;
  const bookings = db.prepare('SELECT COUNT(*) AS c FROM bookings').get().c;
  if (customers || bookings) {
    throw new Error(
      `${dbFile} was made by the older, unencrypted version and holds ${customers} customer(s) and ${bookings} booking(s).\n` +
        'Move that file somewhere safe, or run "npm run reset-db" to erase it, then start again.'
    );
  }
  db.pragma('wal_checkpoint(TRUNCATE)');
  db.close();
  const backup = dbFile.replace(/\.db$/, `-before-encryption-${Date.now()}.db`);
  fs.renameSync(dbFile, backup);
  ['-wal', '-shm'].forEach((suffix) => fs.rmSync(dbFile + suffix, { force: true }));
  console.log(`[DB] The old unencrypted database had no customers. Kept as ${path.basename(backup)}; starting a new one.`);
  db = openDatabase();
}

// ============================================================================
// SCHEMA
// ============================================================================
// Protected tables share four columns, written only by services/vault.js:
//   sealed       ciphertext of every private field in the row
//   enc_version  version of the RSA or ECC key that encrypted it
//   mac_version  version of the HMAC key
//   tag          HMAC-SHA256 over all other columns
// *_lookup columns hold an HMAC of a private value, so it can still be searched.
const SEALED = 'sealed TEXT, enc_version INTEGER, mac_version INTEGER NOT NULL DEFAULT 0, tag TEXT NOT NULL';

db.exec(`
CREATE TABLE IF NOT EXISTS crypto_keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  purpose TEXT NOT NULL,                          -- identity | records | mac | lookup | session
  algorithm TEXT NOT NULL,
  version INTEGER NOT NULL,
  status TEXT NOT NULL,                           -- active | retired
  public_key TEXT,
  wrapped_secret TEXT,                            -- RSA-encrypted under the master key; erased on retirement
  created_at TEXT NOT NULL,
  retired_at TEXT,
  tag TEXT NOT NULL,
  UNIQUE (purpose, version)
);

CREATE TABLE IF NOT EXISTS workshops (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ${SEALED}
);

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email_lookup TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL,                             -- user | admin
  status TEXT NOT NULL,                           -- active | suspended
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  totp_last_step INTEGER,                         -- a one-time code works once
  created_at TEXT NOT NULL,
  ${SEALED}
);

/* Guest, half-finished login and full sessions. The token itself is never stored. */
CREATE TABLE IF NOT EXISTS sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token_hash TEXT UNIQUE NOT NULL,
  kind TEXT NOT NULL,                             -- guest | pending | full
  user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
  attempts INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  ${SEALED}
);

CREATE TABLE IF NOT EXISTS password_resets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT UNIQUE NOT NULL,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL,
  ${SEALED}
);

/* Brute-force protection: failed logins per email address. */
CREATE TABLE IF NOT EXISTS login_attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email_lookup TEXT UNIQUE NOT NULL,
  ${SEALED}
);

CREATE TABLE IF NOT EXISTS eoi_submissions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_lookup TEXT,                               -- NULL when sent by a visitor
  ${SEALED}
);

/* Who booked what, when, and whether they paid are all inside the ciphertext. */
CREATE TABLE IF NOT EXISTS bookings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_lookup TEXT NOT NULL,
  workshop_lookup TEXT NOT NULL,
  tran_lookup TEXT UNIQUE,
  payment_lookup TEXT,
  ${SEALED}
);

/* Append-only audit trail of everything that happens to a payment. */
CREATE TABLE IF NOT EXISTS payment_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  booking_lookup TEXT NOT NULL,
  ${SEALED}
);

/* Rows created by the built-in sandbox gateway (one per checkout session). */
CREATE TABLE IF NOT EXISTS sandbox_sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_lookup TEXT UNIQUE NOT NULL,
  tran_lookup TEXT NOT NULL,
  val_lookup TEXT,
  ${SEALED}
);

CREATE TABLE IF NOT EXISTS reviews (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_lookup TEXT NOT NULL,
  workshop_lookup TEXT NOT NULL,
  ${SEALED},
  UNIQUE (user_lookup, workshop_lookup)
);

/* Role changes, suspensions, key rotations and similar administrator actions. */
CREATE TABLE IF NOT EXISTS security_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ${SEALED}
);

CREATE INDEX IF NOT EXISTS idx_bookings_workshop ON bookings(workshop_lookup);
CREATE INDEX IF NOT EXISTS idx_bookings_user ON bookings(user_lookup);
CREATE INDEX IF NOT EXISTS idx_bookings_payment ON bookings(payment_lookup);
CREATE INDEX IF NOT EXISTS idx_events_booking ON payment_events(booking_lookup);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_reviews_workshop ON reviews(workshop_lookup);
`);

module.exports = db;
