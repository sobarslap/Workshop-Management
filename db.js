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

/* The public catalogue. Nothing here is personal, so it stays readable. */
CREATE TABLE IF NOT EXISTS workshops (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  description TEXT,
  workshop_date TEXT NOT NULL,
  capacity INTEGER NOT NULL,
  price REAL NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',          -- active | cancelled
  location TEXT,
  instructor TEXT,
  start_time TEXT,
  end_time TEXT,
  level TEXT,
  created_at TEXT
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

/* Brute-force protection. Keyed by the email's HMAC, so it lists no addresses. */
CREATE TABLE IF NOT EXISTS login_attempts (
  email_lookup TEXT PRIMARY KEY,
  attempts INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT
);

CREATE TABLE IF NOT EXISTS eoi_submissions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER REFERENCES users(id),           -- NULL when sent by a visitor
  workshop_id INTEGER REFERENCES workshops(id),
  status TEXT NOT NULL,                           -- New | Contacted | Converted | Closed
  created_at TEXT NOT NULL,
  updated_at TEXT,
  handled_at TEXT,
  ${SEALED}
);

CREATE TABLE IF NOT EXISTS bookings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  workshop_id INTEGER NOT NULL REFERENCES workshops(id),
  payment_status TEXT NOT NULL,                   -- Pending | Paid | Failed | Cancelled | Expired | Refunded
  attempts INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT,
  paid_at TEXT,
  refunded_at TEXT,
  tran_lookup TEXT UNIQUE,
  payment_lookup TEXT,
  ${SEALED}
);

/* Append-only audit trail of everything that happens to a payment. */
CREATE TABLE IF NOT EXISTS payment_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  booking_id INTEGER NOT NULL REFERENCES bookings(id) ON DELETE CASCADE,
  event TEXT NOT NULL,
  created_at TEXT NOT NULL,
  ${SEALED}
);

/* Rows created by the built-in sandbox gateway (one per checkout session). */
CREATE TABLE IF NOT EXISTS sandbox_sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_lookup TEXT UNIQUE NOT NULL,
  tran_lookup TEXT NOT NULL,
  val_lookup TEXT,
  status TEXT NOT NULL,                           -- CREATED | VALID | FAILED | CANCELLED | REFUNDED
  created_at TEXT NOT NULL,
  completed_at TEXT,
  ${SEALED}
);

CREATE TABLE IF NOT EXISTS reviews (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  workshop_id INTEGER NOT NULL REFERENCES workshops(id),
  status TEXT NOT NULL,                           -- visible | hidden
  created_at TEXT NOT NULL,
  updated_at TEXT,
  ${SEALED},
  UNIQUE (user_id, workshop_id)
);

/* Role changes, suspensions, key rotations and similar administrator actions. */
CREATE TABLE IF NOT EXISTS security_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_id INTEGER,
  event TEXT NOT NULL,
  created_at TEXT NOT NULL,
  ${SEALED}
);

CREATE INDEX IF NOT EXISTS idx_bookings_workshop ON bookings(workshop_id);
CREATE INDEX IF NOT EXISTS idx_bookings_user ON bookings(user_id);
CREATE INDEX IF NOT EXISTS idx_bookings_status ON bookings(payment_status);
CREATE INDEX IF NOT EXISTS idx_bookings_payment ON bookings(payment_lookup);
CREATE INDEX IF NOT EXISTS idx_events_booking ON payment_events(booking_id);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_reviews_workshop ON reviews(workshop_id);
`);

// ============================================================================
// SEED DATA (only when the tables are empty)
// ============================================================================
function futureDate(daysFromNow) {
  const d = new Date();
  d.setDate(d.getDate() + daysFromNow);
  return d.toISOString().slice(0, 10);
}

const workshopCount = db.prepare('SELECT COUNT(*) AS c FROM workshops').get().c;
if (workshopCount === 0) {
  const insert = db.prepare(
    `INSERT INTO workshops
      (title, description, workshop_date, capacity, price, location, instructor, start_time, end_time, level, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)`
  );
  // Prices are in BDT — both SSLCommerz and bKash settle in Bangladeshi Taka.
  insert.run(
    'Leadership Essentials',
    'A one-day intensive on modern leadership practice for team leads and new managers. Covers delegation, feedback conversations, and running a team through change.',
    futureDate(24), 20, 4500, 'Gulshan Training Centre, Dhaka', 'Farhana Rahman', '09:30', '17:00', 'Intermediate'
  );
  insert.run(
    'Data Analytics Bootcamp',
    'Hands-on workshop covering practical analytics: cleaning real datasets, building dashboards, and presenting findings that a board will actually act on.',
    futureDate(31), 15, 7500, 'Banani Corporate Hub, Dhaka', 'Tanvir Hasan', '09:00', '17:30', 'Beginner'
  );
  insert.run(
    'Corporate Communication Skills',
    'Sharpen professional writing, presentation delivery, and client-facing communication. Includes a filmed practice session with individual feedback.',
    futureDate(45), 25, 3500, 'Motijheel Business Centre, Dhaka', 'Nusrat Jahan', '10:00', '16:00', 'Beginner'
  );
  insert.run(
    'Project Management Fundamentals',
    'Introductory workshop on PM frameworks (Agile and Waterfall) with case studies drawn from local industry. Preparation towards PMP/CAPM foundations.',
    futureDate(59), 20, 6000, 'Gulshan Training Centre, Dhaka', 'Imran Kabir', '09:30', '17:00', 'Intermediate'
  );
  insert.run(
    'Negotiation & Client Retention',
    'A practical negotiation lab for account managers and sales leads. Role-play driven, with a focus on renewals and difficult pricing conversations.',
    futureDate(38), 12, 8500, 'Bashundhara Conference Suite, Dhaka', 'Sabrina Alam', '09:30', '16:30', 'Advanced'
  );
  insert.run(
    'Cybersecurity Awareness for Teams',
    'Non-technical security training for the whole organisation: phishing, password hygiene, device policy, and what to do in the first hour of an incident.',
    futureDate(17), 30, 2500, 'Online (Live)', 'Rakib Chowdhury', '14:00', '17:00', 'Beginner'
  );
}

module.exports = db;
