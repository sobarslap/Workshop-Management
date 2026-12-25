/**
 * Session management, replacing express-session.
 *
 * Cookie     <64 random hex characters>.<HMAC signature>
 * Database   only an HMAC of the token, so a stolen database holds no usable login
 *
 * guest     remembers messages and where to return to; grants nothing
 * pending   password accepted, second factor still missing; grants nothing
 * full      both factors passed
 *
 * The token is replaced at every step up, which defeats session fixation. A
 * session ends after an idle period, after a fixed maximum, when the browser
 * identity changes, or at once when it is revoked.
 */
const config = require('../config');
const keys = require('./keys');
const vault = require('./vault');
const { randomHex, hmacSha256, constantTimeEqual } = require('../crypto-core');

const COOKIE = 'cw_session';
const PENDING_MINUTES = 5;
const MINUTE = 60000;

const mac = (label, token) => hmacSha256(keys.secret('session'), `${label}:${token}`).toString('hex');
const tokenHash = (token) => mac('store', token);
const csrfFor = (token) => mac('csrf', token);
const inFuture = (ms) => new Date(Date.now() + ms).toISOString();

function readCookie(req) {
  const pair = (req.headers.cookie || '').split(';').map((p) => p.trim()).find((p) => p.startsWith(`${COOKIE}=`));
  const [token, signature] = (pair ? pair.slice(COOKIE.length + 1) : '').split('.');
  if (!/^[0-9a-f]{64}$/.test(token) || !signature) return null;
  return constantTimeEqual(mac('sign', token), signature) ? token : null;
}

const cookieOptions = () => ({ httpOnly: true, secure: config.auth.cookieSecure, sameSite: 'lax', path: '/' });

function issueToken(res) {
  const token = randomHex(32);
  res.cookie(COOKIE, `${token}.${mac('sign', token)}`, cookieOptions());
  return token;
}

const userAgentOf = (req) => (req.get('user-agent') || 'Unknown device').slice(0, 200);

/** Finds a live session for the token, or null. Expired and hijacked ones are deleted. */
function find(req, token) {
  let session;
  try {
    session = vault.get('sessions', 'token_hash = ?', tokenHash(token));
  } catch (err) {
    if (!(err instanceof vault.IntegrityError)) throw err;
    console.error(`[INTEGRITY] ${err.message} Session dropped.`);
    vault.remove('sessions', 'id = ?', err.rowId);
    return null;
  }
  if (!session) return null;

  const idleLimit = config.auth.sessionIdleMinutes * MINUTE;
  const expired = Date.parse(session.expires_at) < Date.now() || Date.now() - Date.parse(session.last_seen_at) > idleLimit;
  const moved = session.user_agent !== userAgentOf(req);
  if (moved && session.kind !== 'guest') console.warn(`[AUTH] Session ${session.id} was used from a different browser and has been revoked.`);
  if (expired || moved) {
    vault.remove('sessions', 'id = ?', session.id);
    return null;
  }

  if (Date.now() - Date.parse(session.last_seen_at) > MINUTE) {
    vault.update('sessions', session.id, { last_seen_at: new Date().toISOString() });
  }
  return { ...session, data: JSON.parse(session.data || '{}') };
}

function create(req, token, kind, userId, data) {
  const lifetime = kind === 'pending' ? PENDING_MINUTES * MINUTE : kind === 'full' ? config.auth.sessionMaxHours * 60 * MINUTE : config.auth.sessionIdleMinutes * MINUTE;
  const row = {
    token_hash: tokenHash(token), kind, user_id: userId, last_seen_at: new Date().toISOString(),
    expires_at: inFuture(lifetime), user_agent: userAgentOf(req), data: JSON.stringify(data),
  };
  const id = vault.insert('sessions', row);
  return { ...row, id, attempts: 0, data };
}

/** Replaces the current session with a new one under a fresh token. */
function start(req, res, kind, userId) {
  vault.remove('sessions', 'expires_at < ?', new Date().toISOString());
  const data = { returnTo: req.session?.data.returnTo };
  if (req.session) vault.remove('sessions', 'id = ?', req.session.id);
  req.sessionToken = issueToken(res);
  req.session = create(req, req.sessionToken, kind, userId, data);
}

function end(req, res) {
  if (req.session) vault.remove('sessions', 'id = ?', req.session.id);
  req.session = null;
  req.sessionToken = null;
  res.clearCookie(COOKIE, cookieOptions());
}

const revokeUser = (userId, exceptId = 0) => vault.remove('sessions', 'user_id = ? AND id <> ?', userId, exceptId);
const listFor = (userId) => vault.all('sessions', "user_id = ? AND kind = 'full' AND expires_at > ? ORDER BY last_seen_at DESC", userId, new Date().toISOString());

/** Attaches req.session, req.user, req.flash, req.setReturnTo and res.locals.csrfField. */
function middleware(req, res, next) {
  req.sessionToken = readCookie(req);
  req.session = req.sessionToken ? find(req, req.sessionToken) : null;
  req.user = null;

  if (req.session?.user_id) {
    const user = vault.byId('users', req.session.user_id);
    if (!user || user.status !== 'active') end(req, res);
    else if (req.session.kind === 'full') req.user = { id: user.id, name: user.name, email: user.email, role: user.role };
  }

  const save = (change) => {
    if (!req.sessionToken) req.sessionToken = issueToken(res);
    if (!req.session) req.session = create(req, req.sessionToken, 'guest', null, {});
    change(req.session.data);
    vault.update('sessions', req.session.id, { data: JSON.stringify(req.session.data) });
  };

  req.flash = (type, message) => {
    if (message === undefined) {
      const messages = req.session?.data.flash?.[type] || [];
      if (messages.length) save((data) => delete data.flash[type]);
      return messages;
    }
    save((data) => {
      data.flash = data.flash || {};
      (data.flash[type] = data.flash[type] || []).push(String(message));
    });
  };

  req.setReturnTo = (url) => {
    if (url) save((data) => { data.returnTo = url; });
  };

  Object.defineProperty(res.locals, 'csrfField', {
    enumerable: true,
    get: () => {
      if (!req.sessionToken) req.sessionToken = issueToken(res);
      return `<input type="hidden" name="_csrf" value="${csrfFor(req.sessionToken)}">`;
    },
  });
  next();
}

// Payment gateways post here from their own sites. These routes verify the
// payment with the gateway instead.
const CSRF_EXEMPT = /^\/payment\//;

function csrfProtection(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method) || CSRF_EXEMPT.test(req.path)) return next();
  if (req.sessionToken && constantTimeEqual(csrfFor(req.sessionToken), String(req.body?._csrf || ''))) return next();
  res.status(403).render('error', { code: 403, message: 'This form has expired. Go back, reload the page and try again.', title: 'Form expired' });
}

/** "Chrome on Windows" is enough for a person to recognise their own device. */
function deviceName(userAgent) {
  const ua = userAgent || '';
  const pick = (options) => options.find(([pattern]) => pattern.test(ua))?.[1];
  const browser = pick([[/Edg/, 'Edge'], [/OPR/, 'Opera'], [/Firefox/, 'Firefox'], [/Chrome/, 'Chrome'], [/Safari/, 'Safari']]) || 'Unknown browser';
  const system = pick([[/Windows/, 'Windows'], [/Android/, 'Android'], [/iPhone|iPad/, 'iOS'], [/Mac OS/, 'macOS'], [/Linux/, 'Linux']]);
  return system ? `${browser} on ${system}` : browser;
}

module.exports = { deviceName, COOKIE, middleware, csrfProtection, start, end, revokeUser, listFor };
