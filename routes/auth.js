/** Registration, two-step login, logout and password reset. */
const express = require('express');
const qrcode = require('qrcode-generator');
const config = require('../config');
const accounts = require('../services/accounts');
const passwords = require('../services/passwords');
const sessions = require('../services/sessions');
const vault = require('../services/vault');
const mailer = require('../services/mailer');

const router = express.Router();
const MAX_CODE_ATTEMPTS = 5;

const homeFor = (user) => (user.role === 'admin' ? '/admin/dashboard' : '/workshops');

// ---------- Step 0: create an account ----------
router.get('/register', (req, res) => {
  if (req.user) return res.redirect('/workshops');
  res.render('register', { form: {}, title: 'Create an account' });
});

router.post('/register', async (req, res) => {
  const { name, email, phone, company, password, confirm_password } = req.body;
  const fail = (message) => {
    req.flash('error', message);
    return res.render('register', { form: { name, email, phone, company }, title: 'Create an account' });
  };

  if (!name?.trim() || !email || !password) return fail('Name, email and password are all required.');
  const strength = passwords.checkPassword(password);
  if (!strength.ok) return fail(strength.message);
  if (password !== confirm_password) return fail('The two passwords do not match.');
  if (!accounts.isEmail(accounts.cleanEmail(email))) return fail('Please enter a valid email address.');
  const taken = 'An account with that email already exists. Try logging in instead.';
  if (accounts.findByEmail(email)) return fail(taken);

  let userId;
  try {
    userId = await accounts.create({ name, email, phone, company, password });
  } catch (err) {
    if (/UNIQUE/.test(err.message)) return fail(taken); // two sign-ups at the same moment
    throw err;
  }

  sessions.start(req, res, 'pending', userId);
  await mailer.sendMail(mailer.welcome({ user: vault.byId('users', userId), browseUrl: `${config.baseUrl}/workshops` }));
  res.redirect('/login/setup');
});

// ---------- Step 1: password ----------
router.get('/login', (req, res) => {
  if (req.user) return res.redirect(homeFor(req.user));
  // Only paths on this site, so a crafted link cannot send someone elsewhere after login.
  if (/^\/(?![/\\])[^\r\n]*$/.test(req.query.next || '')) req.setReturnTo(req.query.next);
  res.render('login', { form: {}, title: 'Log in' });
});

router.post('/login', async (req, res) => {
  const email = accounts.cleanEmail(req.body.email);
  const fail = (message) => {
    req.flash('error', message);
    return res.render('login', { form: { email }, title: 'Log in' });
  };

  const failLocked = ({ minutesLeft }) => fail(`Too many failed attempts. Try again in ${minutesLeft} minute(s).`);
  let lock = accounts.lockState(email);
  if (lock.locked) return failLocked(lock);

  const user = accounts.findByEmail(email);
  const correct = await passwords.verifyPassword(req.body.password, user?.password_hash);
  // Again, because many guesses sent at once all pass the first check.
  lock = accounts.lockState(email);
  if (lock.locked) return failLocked(lock);
  if (!correct) {
    const state = accounts.recordFailure(email);
    if (state.locked) return fail(`Too many failed attempts. This account is locked for ${config.auth.lockoutMinutes} minutes.`);
    return fail(
      state.remaining <= 2
        ? `Invalid email or password. ${state.remaining} attempt(s) left before the account locks.`
        : 'Invalid email or password.'
    );
  }
  if (user.status !== 'active') return fail('This account is suspended. Please contact support.');

  // The password alone opens nothing: this session is only allowed to submit a code.
  sessions.start(req, res, 'pending', user.id);
  res.redirect(user.totp_enabled ? '/login/verify' : '/login/setup');
});

// ---------- Step 2: one-time code ----------
function requirePending(req, res, next) {
  if (req.user) return res.redirect(homeFor(req.user));
  if (req.session?.kind !== 'pending') {
    req.flash('error', 'That login has expired. Please start again.');
    return res.redirect('/login');
  }
  req.pendingUser = vault.byId('users', req.session.user_id);
  next();
}

function renderSetup(req, res) {
  const secret = accounts.enrolmentSecret(req.pendingUser);
  const qr = qrcode(0, 'M');
  qr.addData(accounts.otpauthUri(req.pendingUser, secret));
  qr.make();
  res.set('Cache-Control', 'no-store');
  res.render('login-setup', { qr: qr.createSvgTag({ cellSize: 5, margin: 10, scalable: true }), secret, title: 'Set up two-step login' });
}

router.get('/login/setup', requirePending, (req, res) => {
  if (req.pendingUser.totp_enabled) return res.redirect('/login/verify'); // never show an active secret again
  renderSetup(req, res);
});

router.get('/login/verify', requirePending, (req, res) => {
  if (!req.pendingUser.totp_enabled) return res.redirect('/login/setup');
  res.render('login-verify', { title: 'Enter your code' });
});

router.post('/login/verify', requirePending, (req, res) => {
  const user = req.pendingUser;
  if (accounts.lockState(user.email).locked) {
    sessions.end(req, res);
    req.flash('error', 'Too many failed attempts. Please try again later.');
    return res.redirect('/login');
  }

  const result = accounts.verifyCode(user, req.body.code);
  if (result !== 'ok') {
    const attempts = req.session.attempts + 1;
    const state = result === 'wrong' ? accounts.recordFailure(user.email) : { locked: false };
    if (state.locked || attempts >= MAX_CODE_ATTEMPTS) {
      sessions.end(req, res);
      req.flash('error', 'Too many wrong codes. Please log in again later.');
      return res.redirect('/login');
    }
    vault.update('sessions', req.session.id, { attempts });
    req.flash('error', result === 'reused' ? 'That code was already used. Wait for the next one.' : 'That code is not correct.');
    return res.redirect(user.totp_enabled ? '/login/verify' : '/login/setup');
  }

  accounts.clearFailures(user.email);
  sessions.start(req, res, 'full', user.id);
  const target = req.session.data.returnTo || homeFor(user);
  req.flash('success', `Welcome${user.totp_enabled ? ' back' : ''}, ${user.name.split(' ')[0]}.`);
  res.redirect(target);
});

router.post('/logout', (req, res) => {
  sessions.end(req, res);
  res.redirect('/');
});

// ---------- Forgotten password ----------
router.get('/forgot-password', (req, res) => {
  res.render('forgot-password', { form: {}, title: 'Reset your password' });
});

router.post('/forgot-password', (req, res) => {
  const email = accounts.cleanEmail(req.body.email);
  const user = accounts.findByEmail(email);
  if (user && user.status === 'active') {
    const resetUrl = `${config.baseUrl}/reset-password/${accounts.createResetToken(user)}`;
    // Not awaited: waiting for the mail server would reveal that the account exists.
    mailer.sendMail(mailer.passwordReset({ user, resetUrl, expiresMinutes: config.auth.resetTokenMinutes }));
  }
  res.render('forgot-password-sent', { email, title: 'Check your email' });
});

router.get('/reset-password/:token', (req, res) => {
  if (!accounts.findValidReset(req.params.token)) {
    return res.status(400).render('error', {
      code: 400, message: 'That password reset link is invalid or has expired. Request a new one from the login page.', title: 'Link expired',
    });
  }
  res.render('reset-password', { token: req.params.token, title: 'Choose a new password' });
});

router.post('/reset-password/:token', async (req, res) => {
  const record = accounts.findValidReset(req.params.token);
  if (!record) {
    req.flash('error', 'That reset link is no longer valid. Please request a new one.');
    return res.redirect('/forgot-password');
  }
  const { password, confirm_password } = req.body;
  const strength = passwords.checkPassword(password);
  const problem = !strength.ok ? strength.message : password !== confirm_password ? 'The two passwords do not match.' : null;
  if (problem) {
    req.flash('error', problem);
    return res.render('reset-password', { token: req.params.token, title: 'Choose a new password' });
  }

  accounts.consumeReset(record.id); // before the slow hash, so the link cannot be used twice at once
  await accounts.setPassword(record.user_id, password);
  sessions.revokeUser(record.user_id);
  accounts.clearFailures(vault.byId('users', record.user_id).email);
  req.flash('success', 'Your password has been changed. Please log in with it.');
  res.redirect('/login');
});

module.exports = router;
