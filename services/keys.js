/**
 * Key management module: generation, distribution, storage and rotation.
 *
 * Master key (RSA pair plus a MAC key)   lives outside the database
 *   └─ wraps the secret half of every working key in the crypto_keys table
 *        identity  RSA-2048   names, emails, phones, companies, 2FA secrets
 *        records   ECC P-256  bookings, payments, enquiries, reviews, sessions
 *        mac       HMAC       row tags
 *        lookup    HMAC       searchable fingerprints of emails and references
 *        session   HMAC       session, CSRF and reset tokens
 *
 * Anyone can encrypt to a public key, so wrapping alone would let someone with
 * database access plant a key of their own. Each key row therefore also carries
 * a tag made with the master MAC key.
 */
const fs = require('fs');
const path = require('path');
const db = require('../db');
const config = require('../config');
const { rsa, ecc, randomBytes, hmacSha256, verifyHmacSha256, sha256, bytesToBigInt, bigIntToBytes } = require('../crypto-core');

const ALGORITHMS = { identity: 'RSA-2048', records: 'ECC-P256', mac: 'HMAC-SHA256', lookup: 'HMAC-SHA256', session: 'HMAC-SHA256' };
const PRIME_BYTES = 128;

let master = null;
let previousMaster = null;
let versions = {}; // purpose -> Map(version -> { row, publicKey, secret })

// ============================================================================
// MASTER KEY
// ============================================================================
function parseMaster(json) {
  const privateKey = rsa.privateKeyFromPrimes(BigInt(`0x${json.p}`), BigInt(`0x${json.q}`));
  return { json, privateKey, publicKey: { n: privateKey.n, e: privateKey.e }, mac: Buffer.from(json.mac, 'hex') };
}

function generateMaster() {
  const { privateKey } = rsa.generateKeyPair(2048);
  return parseMaster({ p: privateKey.p.toString(16), q: privateKey.q.toString(16), mac: randomBytes(32).toString('hex') });
}

function writeMasterFile(content) {
  fs.mkdirSync(path.dirname(config.masterKeyFile), { recursive: true });
  const temporary = `${config.masterKeyFile}.tmp`;
  fs.writeFileSync(temporary, JSON.stringify(content, null, 2), { mode: 0o600 });
  fs.renameSync(temporary, config.masterKeyFile);
}

function loadMaster() {
  if (config.masterKey) {
    master = parseMaster(JSON.parse(Buffer.from(config.masterKey, 'base64').toString('utf8')));
    return;
  }
  if (fs.existsSync(config.masterKeyFile)) {
    const content = JSON.parse(fs.readFileSync(config.masterKeyFile, 'utf8'));
    master = parseMaster(content.current);
    previousMaster = content.previous ? parseMaster(content.previous) : null;
    return;
  }
  if (db.prepare('SELECT COUNT(*) AS c FROM crypto_keys').get().c > 0) {
    throw new Error(
      `The master key is missing (${config.masterKeyFile}), so this database cannot be decrypted.\n` +
        'Restore that file, or run "npm run reset-db" to start with an empty database.'
    );
  }
  master = generateMaster();
  writeMasterFile({ current: master.json });
  console.log(`[KEYS] New master key saved to ${path.relative(process.cwd(), config.masterKeyFile)}. Back it up; without it the data is lost.`);
}

// ============================================================================
// WORKING KEYS
// ============================================================================
const tagInput = (r) =>
  JSON.stringify([r.purpose, r.algorithm, r.version, r.status, r.public_key, r.wrapped_secret, r.created_at, r.retired_at]);

const tagFor = (row, withMaster) => hmacSha256(withMaster.mac, tagInput(row)).toString('hex');
const wrap = (secret, withMaster) => rsa.encrypt(secret, withMaster.publicKey).toString('base64');
const unwrap = (wrapped, withMaster) => rsa.decrypt(Buffer.from(wrapped, 'base64'), withMaster.privateKey);

function createMaterial(purpose) {
  if (purpose === 'identity') {
    const { publicKey, privateKey } = rsa.generateKeyPair(2048);
    return {
      publicKey: JSON.stringify({ n: publicKey.n.toString(16), e: publicKey.e.toString(16) }),
      secret: Buffer.concat([bigIntToBytes(privateKey.p, PRIME_BYTES), bigIntToBytes(privateKey.q, PRIME_BYTES)]),
    };
  }
  if (purpose === 'records') {
    const { publicKey, privateKey } = ecc.generateKeyPair();
    return {
      publicKey: JSON.stringify({ x: publicKey.x.toString(16), y: publicKey.y.toString(16) }),
      secret: bigIntToBytes(privateKey.d, 32),
    };
  }
  return { publicKey: null, secret: randomBytes(32) };
}

function openRow(row) {
  const fields = row.public_key ? JSON.parse(row.public_key) : null;
  const publicKey = fields && Object.fromEntries(Object.entries(fields).map(([k, v]) => [k, BigInt(`0x${v}`)]));
  if (!row.wrapped_secret) return { row, publicKey, secret: null };
  const bytes = unwrap(row.wrapped_secret, master);
  let secret = bytes;
  if (row.purpose === 'identity') {
    secret = rsa.privateKeyFromPrimes(bytesToBigInt(bytes.subarray(0, PRIME_BYTES)), bytesToBigInt(bytes.subarray(PRIME_BYTES)));
  } else if (row.purpose === 'records') {
    secret = { d: bytesToBigInt(bytes) };
  }
  return { row, publicKey, secret };
}

function load() {
  const next = Object.fromEntries(Object.keys(ALGORITHMS).map((p) => [p, new Map()]));
  for (const row of db.prepare('SELECT * FROM crypto_keys ORDER BY version').all()) {
    if (!verifyHmacSha256(master.mac, tagInput(row), row.tag)) {
      throw new Error(`Key row ${row.purpose} v${row.version} failed its integrity check. The database or the master key was changed.`);
    }
    next[row.purpose].set(row.version, openRow(row));
  }
  versions = next;
}

function entry(purpose, version) {
  const list = versions[purpose];
  const found = version ? list.get(version) : [...list.values()].find((k) => k.row.status === 'active');
  if (!found) throw new Error(`No ${purpose} key${version ? ` v${version}` : ''} is available`);
  return found;
}

/** Creates the next version. Call inside a transaction, then retire the old one. */
function generate(purpose) {
  const { publicKey, secret } = createMaterial(purpose);
  const version = Math.max(0, ...versions[purpose].keys()) + 1;
  const row = {
    purpose, algorithm: ALGORITHMS[purpose], version, status: 'active', public_key: publicKey,
    wrapped_secret: wrap(secret, master), created_at: new Date().toISOString(), retired_at: null,
  };
  db.prepare(
    `INSERT INTO crypto_keys (purpose, algorithm, version, status, public_key, wrapped_secret, created_at, tag)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(purpose, row.algorithm, version, row.status, publicKey, row.wrapped_secret, row.created_at, tagFor(row, master));
  versions[purpose].set(version, openRow(row));
  return version;
}

/** Marks a version retired and erases its secret, so it can never decrypt again. */
function retire(purpose, version) {
  const row = { ...entry(purpose, version).row, status: 'retired', wrapped_secret: null, retired_at: new Date().toISOString() };
  db.prepare('UPDATE crypto_keys SET status = ?, wrapped_secret = NULL, retired_at = ?, tag = ? WHERE purpose = ? AND version = ?').run(
    row.status, row.retired_at, tagFor(row, master), purpose, version
  );
}

// ============================================================================
// MASTER ROTATION
// ============================================================================
function rewrapAll(from, to) {
  db.exec('BEGIN IMMEDIATE');
  try {
    for (const row of db.prepare('SELECT * FROM crypto_keys').all()) {
      if (!verifyHmacSha256(from.mac, tagInput(row), row.tag)) throw new Error(`Key row ${row.purpose} v${row.version} failed its integrity check.`);
      if (row.wrapped_secret) row.wrapped_secret = wrap(unwrap(row.wrapped_secret, from), to);
      db.prepare('UPDATE crypto_keys SET wrapped_secret = ?, tag = ? WHERE id = ?').run(row.wrapped_secret, tagFor(row, to), row.id);
    }
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

/** The file holds both master keys until every row is rewrapped, so a crash loses nothing. */
function rotateMaster() {
  if (config.masterKey) throw new Error('The master key comes from MASTER_KEY. Rotate it with a key file instead.');
  const next = generateMaster();
  writeMasterFile({ current: next.json, previous: master.json });
  rewrapAll(master, next);
  writeMasterFile({ current: next.json });
  master = next;
  load();
}

function finishInterruptedRotation() {
  if (!previousMaster) return;
  const row = db.prepare('SELECT * FROM crypto_keys LIMIT 1').get();
  if (row && !verifyHmacSha256(master.mac, tagInput(row), row.tag)) rewrapAll(previousMaster, master);
  writeMasterFile({ current: master.json });
  previousMaster = null;
}

// ============================================================================
// START-UP
// ============================================================================
loadMaster();
finishInterruptedRotation();
load();
for (const purpose of Object.keys(ALGORITHMS)) {
  if (![...versions[purpose].values()].some((k) => k.row.status === 'active')) generate(purpose);
}

const fingerprint = (text) => sha256(text).toString('hex').slice(0, 16).match(/.{4}/g).join(' ');

module.exports = {
  PURPOSES: Object.keys(ALGORITHMS),
  activeVersion: (purpose) => entry(purpose).row.version,
  /** Distribution: encrypting code receives only the public half. */
  publicKey: (purpose, version) => entry(purpose, version).publicKey,
  secret: (purpose, version) => {
    const { secret } = entry(purpose, version);
    if (!secret) throw new Error(`The ${purpose} key v${version} has been retired`);
    return secret;
  },
  generate,
  retire,
  reload: load,
  rotateMaster,
  /** Public details for the admin page and /api/public-keys. Never includes secrets. */
  describe: () =>
    Object.values(versions).flatMap((list) =>
      [...list.values()].map(({ row }) => ({
        purpose: row.purpose, algorithm: row.algorithm, version: row.version, status: row.status,
        created_at: row.created_at, retired_at: row.retired_at,
        public_key: row.public_key ? JSON.parse(row.public_key) : null,
        fingerprint: row.public_key ? fingerprint(row.public_key) : null,
      }))
    ),
};
