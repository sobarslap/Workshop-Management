/** Accounts: lookup, creation, two-step login, password reset and login throttling. */
const db = require('../db');
const config = require('../config');
const vault = require('./vault');
const keys = require('./keys');
const passwords = require('./passwords');
const { randomBytes, randomHex, hmacSha256, totp } = require('../crypto-core');

const cleanEmail = (email) => String(email || '').toLowerCase().trim().slice(0, 254); // the longest valid address
const isEmail = (email) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);

/** The stored email is ciphertext, so the account is found through the email's HMAC. */
const findByEmail = (email) => vault.get('users', 'email_lookup = ?', vault.lookup('email', cleanEmail(email)));

async function create({ name, email, phone, company, password, role = 'user' }) {
  return vault.insert('users', {
    name: name.trim(), email: cleanEmail(email), phone: phone || '', company: company || '',
    password_hash: await passwords.hashPassword(password), role, status: 'active',
  });
}

async function setPassword(userId, password) {
  vault.update('users', userId, { password_hash: await passwords.hashPassword(password) });
}

/** First start only. Without ADMIN_PASSWORD a random one is printed once. */
async function ensureAdmin() {
  if (db.prepare("SELECT 1 FROM users WHERE role = 'admin'").get()) return;
  const password = config.admin.password || `${randomHex(6)}-${randomHex(3)}`;
  await create({ name: 'Administrator', email: config.admin.email, company: config.brand.name, password, role: 'admin' });
  console.log(`\n  Administrator account created: ${config.admin.email}`);
  if (!config.admin.password) console.log(`  Password (shown only now): ${password}`);
  console.log('  The first login asks you to set up an authenticator app.\n');
}

// ============================================================================
// SECOND FACTOR
// ============================================================================
/** Returns the user's authenticator secret, making one on the first visit to setup. */
function enrolmentSecret(user) {
  if (user.totp_secret) return user.totp_secret;
  const secret = totp.base32Encode(randomBytes(20));
  vault.update('users', user.id, { totp_secret: secret });
  return secret;
}

function otpauthUri(user, secret) {
  const issuer = encodeURIComponent(config.brand.name);
  return `otpauth://totp/${issuer}:${encodeURIComponent(user.email)}?secret=${secret}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30`;
}

/** Accepts a code once. Returns 'ok', 'reused' or 'wrong'. */
function verifyCode(user, code) {
  if (!user.totp_secret) return 'wrong';
  const step = totp.matchStep(totp.base32Decode(user.totp_secret), String(code || '').replace(/\s/g, ''));
  if (step === null) return 'wrong';
  if (user.totp_last_step !== null && step <= user.totp_last_step) return 'reused';
  vault.update('users', user.id, { totp_last_step: step, totp_enabled: 1 });
  return 'ok';
}

const resetSecondFactor = (userId) => vault.update('users', userId, { totp_secret: null, totp_enabled: 0, totp_last_step: null });

// ============================================================================
// PASSWORD RESET
// ============================================================================
const resetHash = (token) => hmacSha256(keys.secret('session'), `reset:${token}`).toString('hex');

function createResetToken(user) {
  vault.remove('password_resets', 'user_id = ?', user.id); // one live link at a time
  const token = randomHex(32);
  vault.insert('password_resets', {
    user_id: user.id, token_hash: resetHash(token),
    expires_at: new Date(Date.now() + config.auth.resetTokenMinutes * 60000).toISOString(),
  });
  return token;
}

function findValidReset(token) {
  const record = vault.get('password_resets', 'token_hash = ?', resetHash(token));
  return record && !record.used_at && Date.parse(record.expires_at) > Date.now() ? record : null;
}

const consumeReset = (id) => vault.update('password_resets', id, { used_at: new Date().toISOString() });

// ============================================================================
// LOGIN THROTTLE (wrong passwords and wrong codes share one counter)
// ============================================================================
const attemptsFor = (email) => vault.get('login_attempts', 'email_lookup = ?', vault.lookup('email', cleanEmail(email)));

function lockState(email) {
  const until = Date.parse(attemptsFor(email)?.locked_until) || 0;
  if (until > Date.now()) return { locked: true, minutesLeft: Math.ceil((until - Date.now()) / 60000) };
  if (until) clearFailures(email);
  return { locked: false };
}

function recordFailure(email) {
  const record = attemptsFor(email);
  const attempts = (record?.attempts || 0) + 1;
  const locked = attempts >= config.auth.maxLoginAttempts;
  const locked_until = locked ? new Date(Date.now() + config.auth.lockoutMinutes * 60000).toISOString() : null;
  if (record) vault.update('login_attempts', record.id, { attempts, locked_until });
  else vault.insert('login_attempts', { email: cleanEmail(email), attempts, locked_until });
  return { locked, remaining: config.auth.maxLoginAttempts - attempts };
}

function clearFailures(email) {
  vault.remove('login_attempts', 'email_lookup = ?', vault.lookup('email', cleanEmail(email)));
}

/** Administrator and security actions, stored encrypted. */
function logSecurity(actorId, event, detail) {
  vault.insert('security_events', { actor_id: actorId, event, detail });
}

module.exports = {
  cleanEmail, isEmail, findByEmail, create, setPassword, ensureAdmin,
  enrolmentSecret, otpauthUri, verifyCode, resetSecondFactor,
  createResetToken, findValidReset, consumeReset,
  lockState, recordFailure, clearFailures, logSecurity,
};
