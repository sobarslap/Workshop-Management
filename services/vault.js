/**
 * Encrypted, tamper-checked storage. Every protected table is read and written
 * here and nowhere else, so no route can store plaintext by accident.
 *
 *   write   encrypt private fields -> store -> tag the whole row with HMAC
 *   read    check the tag -> decrypt. A changed row never reaches decryption.
 */
const db = require('../db');
const keys = require('./keys');
const { rsa, ecc, hmacSha256, verifyHmacSha256 } = require('../crypto-core');

/**
 * key      which key pair encrypts the private fields (null: tag only)
 * private  fields encrypted together into the `sealed` column
 * plain    readable columns, only for account and session bookkeeping, still covered by the tag
 * lookup   column -> private field whose HMAC it stores
 */
const TABLES = {
  users: {
    key: 'identity',
    private: ['name', 'email', 'phone', 'company', 'totp_secret'],
    plain: ['password_hash', 'role', 'status', 'totp_enabled', 'totp_last_step', 'created_at'],
    lookup: { email_lookup: 'email' },
  },
  sessions: {
    key: 'records',
    private: ['user_agent', 'data'],
    plain: ['token_hash', 'kind', 'user_id', 'attempts', 'created_at', 'last_seen_at', 'expires_at'],
  },
  password_resets: { key: null, private: [], plain: ['user_id', 'token_hash', 'expires_at', 'used_at', 'created_at'] },
  login_attempts: { key: 'records', private: ['email', 'attempts', 'locked_until', 'created_at'], lookup: { email_lookup: 'email' } },
  workshops: {
    key: 'records',
    private: ['title', 'description', 'workshop_date', 'capacity', 'price', 'status', 'location', 'instructor', 'start_time', 'end_time', 'level', 'created_at'],
  },
  eoi_submissions: {
    key: 'records',
    private: [
      'user_id', 'workshop_id', 'status', 'name', 'company', 'email', 'phone', 'message',
      'handled_by', 'handled_at', 'created_at', 'updated_at',
    ],
    lookup: { user_lookup: 'user_id' },
  },
  bookings: {
    key: 'records',
    private: [
      'user_id', 'workshop_id', 'payment_status', 'attempts', 'created_at', 'updated_at', 'paid_at', 'refunded_at',
      'attendee_name', 'attendee_email', 'attendee_phone', 'attendee_company', 'attendee_notes',
      'amount', 'currency', 'gateway', 'tran_id', 'session_key', 'val_id', 'payment_id',
      'bank_tran_id', 'card_type', 'payment_note', 'public_token',
    ],
    lookup: { user_lookup: 'user_id', workshop_lookup: 'workshop_id', tran_lookup: 'tran_id', payment_lookup: 'payment_id' },
  },
  payment_events: {
    key: 'records',
    private: ['booking_id', 'event', 'gateway', 'detail', 'payload', 'created_at'],
    lookup: { booking_lookup: 'booking_id' },
  },
  sandbox_sessions: {
    key: 'records',
    private: [
      'session_key', 'tran_id', 'amount', 'currency', 'product_name', 'customer_name',
      'success_url', 'fail_url', 'cancel_url', 'val_id', 'bank_tran_id', 'card_type', 'status', 'created_at', 'completed_at',
    ],
    lookup: { session_lookup: 'session_key', tran_lookup: 'tran_id', val_lookup: 'val_id' },
  },
  reviews: {
    key: 'records',
    private: ['user_id', 'workshop_id', 'status', 'rating', 'comment', 'moderated_by', 'created_at', 'updated_at'],
    lookup: { user_lookup: 'user_id', workshop_lookup: 'workshop_id' },
  },
  security_events: { key: 'records', private: ['actor_id', 'event', 'detail', 'created_at'] },
};

// A column missing from the list above would be left out of the tag. Refuse to start instead.
for (const [table, spec] of Object.entries(TABLES)) {
  spec.plain = spec.plain || [];
  spec.lookup = spec.lookup || {};
  spec.tagged = ['id', ...spec.plain, ...Object.keys(spec.lookup), 'sealed', 'enc_version', 'mac_version'];
  const actual = db.prepare(`PRAGMA table_info(${table})`).all().map((c) => c.name).filter((c) => c !== 'tag');
  if ([...actual].sort().join() !== [...spec.tagged].sort().join()) throw new Error(`Table ${table} does not match its definition in vault.js. If an older version made this database, run "npm run reset-db".`);
}

class IntegrityError extends Error {
  constructor(table, id) {
    super(`${table} #${id} failed its integrity check. It was changed outside the application.`);
    this.name = 'IntegrityError';
    this.table = table;
    this.rowId = id;
  }
}

const now = () => new Date().toISOString();

// ============================================================================
// ROW PROTECTION
// ============================================================================
/** JSON keeps field boundaries unambiguous; the table name and id stop rows being swapped. */
function tagInput(table, row) {
  return JSON.stringify([table, ...TABLES[table].tagged.map((c) => (row[c] == null ? null : String(row[c])))]);
}

function seal(table, values) {
  const spec = TABLES[table];
  if (!spec.key) return { sealed: null, enc_version: null };
  const text = JSON.stringify(spec.private.map((f) => values[f] ?? null));
  const cipher = spec.key === 'identity' ? rsa : ecc;
  return { sealed: cipher.encrypt(text, keys.publicKey(spec.key)).toString('base64'), enc_version: keys.activeVersion(spec.key) };
}

function unseal(table, row) {
  const spec = TABLES[table];
  if (!spec.key) return {};
  const cipher = spec.key === 'identity' ? rsa : ecc;
  const text = cipher.decrypt(Buffer.from(row.sealed, 'base64'), keys.secret(spec.key, row.enc_version)).toString('utf8');
  const values = JSON.parse(text);
  return Object.fromEntries(spec.private.map((f, i) => [f, values[i]]));
}

// Public-key decryption takes milliseconds, so recent results are kept in memory.
// The key is the row's verified tag: any change to the row misses the cache.
const cache = new Map();
// shortcut: past this many rows every page decrypts again, so raise it or add paging before then
const CACHE_LIMIT = 20000;

/** Checks the tag, then decrypts. Throws IntegrityError on any mismatch. */
function open(table, row) {
  let intact = false;
  try {
    intact = verifyHmacSha256(keys.secret('mac', row.mac_version), tagInput(table, row), row.tag);
  } catch {
    /* an unknown key version counts as tampering */
  }
  if (!intact) throw new IntegrityError(table, row.id);

  let secret = cache.get(row.tag);
  if (!secret) {
    secret = unseal(table, row);
    if (cache.size >= CACHE_LIMIT) cache.delete(cache.keys().next().value);
    cache.set(row.tag, secret);
  }
  const plain = Object.fromEntries(['id', ...TABLES[table].plain].map((c) => [c, row[c]]));
  return { ...plain, ...secret };
}

const rawRow = (table, id) => db.prepare(`SELECT * FROM ${table} WHERE id = ?`).get(id);

function retag(table, id) {
  const row = rawRow(table, id);
  const tag = hmacSha256(keys.secret('mac', row.mac_version), tagInput(table, row)).toString('hex');
  db.prepare(`UPDATE ${table} SET tag = ? WHERE id = ?`).run(tag, id);
}

// ============================================================================
// PUBLIC API
// ============================================================================
/**
 * HMAC of a private value, so an exact match can be searched without storing the
 * value. The field name goes in too, or user 2 and workshop 2 would look alike.
 */
function lookup(field, value) {
  return hmacSha256(keys.secret('lookup'), `${field}:${value}`.toLowerCase().trim()).toString('hex');
}

const lookupValue = (field, value) => (value == null || value === '' ? null : lookup(field, value));

let depth = 0;
/** Runs fn atomically. Nested calls join the outer transaction. */
function transaction(fn) {
  if (depth > 0) return fn();
  db.exec('BEGIN IMMEDIATE');
  depth++;
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  } finally {
    depth--;
  }
}

function rejectUnknown(table, values) {
  const spec = TABLES[table];
  const unknown = Object.keys(values).filter((f) => !spec.private.includes(f) && !spec.plain.includes(f));
  if (unknown.length) throw new Error(`Unknown ${table} field: ${unknown.join(', ')}`);
}

function insert(table, values) {
  rejectUnknown(table, values);
  const spec = TABLES[table];
  const row = { created_at: now(), ...values };
  const columns = { ...seal(table, row), mac_version: keys.activeVersion('mac'), tag: '' };
  for (const field of spec.plain) if (row[field] !== undefined) columns[field] = row[field];
  for (const [column, field] of Object.entries(spec.lookup)) columns[column] = lookupValue(field, row[field]);

  const names = Object.keys(columns);
  return transaction(() => {
    const info = db
      .prepare(`INSERT INTO ${table} (${names.join(', ')}) VALUES (${names.map(() => '?').join(', ')})`)
      .run(...names.map((n) => columns[n]));
    const id = Number(info.lastInsertRowid);
    retag(table, id);
    return id;
  });
}

/** First match, or null. Throws IntegrityError if that row was tampered with. */
function get(table, where, ...params) {
  const row = db.prepare(`SELECT * FROM ${table} WHERE ${where}`).get(...params);
  return row ? open(table, row) : null;
}

const byId = (table, id) => get(table, 'id = ?', id);

/** Every intact match. Tampered rows are left out and logged; the admin page lists them. */
function all(table, where = '1 = 1', ...params) {
  const rows = [];
  for (const row of db.prepare(`SELECT * FROM ${table} WHERE ${where}`).all(...params)) {
    try {
      rows.push(open(table, row));
    } catch (err) {
      if (!(err instanceof IntegrityError)) throw err;
      console.error(`[INTEGRITY] ${err.message}`);
    }
  }
  return rows;
}

function update(table, id, fields) {
  rejectUnknown(table, fields);
  const spec = TABLES[table];
  return transaction(() => {
    const current = byId(table, id); // refuses to re-tag a tampered row
    if (!current) return false;
    const columns = {};
    if (Object.keys(fields).some((f) => spec.private.includes(f))) Object.assign(columns, seal(table, { ...current, ...fields }));
    for (const field of spec.plain) if (fields[field] !== undefined) columns[field] = fields[field];
    for (const [column, field] of Object.entries(spec.lookup)) if (field in fields) columns[column] = lookupValue(field, fields[field]);
    columns.mac_version = keys.activeVersion('mac');

    const names = Object.keys(columns);
    db.prepare(`UPDATE ${table} SET ${names.map((n) => `${n} = ?`).join(', ')} WHERE id = ?`).run(...names.map((n) => columns[n]), id);
    retag(table, id);
    return true;
  });
}

// ============================================================================
// INTEGRITY SCAN AND ROTATION
// ============================================================================
function scan() {
  return Object.keys(TABLES).map((table) => {
    const rows = db.prepare(`SELECT * FROM ${table} ORDER BY id`).all();
    const damaged = rows.filter((row) => {
      try {
        open(table, row);
        return false;
      } catch {
        return true;
      }
    });
    return { table, checked: rows.length, damaged: damaged.map((r) => r.id) };
  });
}

/**
 * Replaces the encryption, tag and lookup keys and rewrites every row under the
 * new versions. One transaction: either all rows move or none do.
 */
function rotateKeys() {
  const damaged = scan().filter((t) => t.damaged.length);
  if (damaged.length) {
    throw new Error(`Rotation stopped. Fix the damaged rows first: ${damaged.map((t) => `${t.table} #${t.damaged.join(', #')}`).join('; ')}.`);
  }

  const purposes = ['identity', 'records', 'mac', 'lookup'];
  let count = 0;
  try {
    transaction(() => {
      const contents = Object.keys(TABLES).map((table) => [table, all(table)]);
      const old = purposes.map((p) => [p, keys.activeVersion(p)]);
      for (const [purpose, version] of old) {
        keys.retire(purpose, version);
        keys.reload();
        keys.generate(purpose);
      }
      for (const [table, rows] of contents) {
        const spec = TABLES[table];
        const columns = ['sealed', 'enc_version', 'mac_version', ...Object.keys(spec.lookup)];
        const write = db.prepare(`UPDATE ${table} SET ${columns.map((c) => `${c} = ?`).join(', ')} WHERE id = ?`);
        for (const row of rows) {
          const { sealed, enc_version } = seal(table, row);
          write.run(sealed, enc_version, keys.activeVersion('mac'), ...Object.values(spec.lookup).map((f) => lookupValue(f, row[f])), row.id);
          retag(table, row.id);
          count++;
        }
      }
    });
  } finally {
    cache.clear();
    keys.reload(); // after a rollback this returns to the old versions
  }
  return count;
}

/** New session key. Every session, form token and reset link stops working. */
function rotateSessionKey() {
  try {
    transaction(() => {
      const old = keys.activeVersion('session');
      keys.retire('session', old);
      keys.reload();
      keys.generate('session');
      db.exec('DELETE FROM sessions; DELETE FROM password_resets;');
    });
  } finally {
    keys.reload();
  }
}

module.exports = {
  IntegrityError, lookup, transaction, insert, get, byId, all, update, scan, rotateKeys, rotateSessionKey,
  remove: (table, where, ...params) => db.prepare(`DELETE FROM ${table} WHERE ${where}`).run(...params).changes,
};
