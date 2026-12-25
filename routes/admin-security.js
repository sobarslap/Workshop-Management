/** Administrator pages for accounts, review moderation, keys and integrity. */
const express = require('express');
const db = require('../db');
const accounts = require('../services/accounts');
const keys = require('../services/keys');
const sessions = require('../services/sessions');
const vault = require('../services/vault');
const { PERMISSIONS, requirePermission } = require('../services/permissions');

const router = express.Router();

// ---------- Accounts ----------
router.get('/admin/users', requirePermission('account:manage'), (req, res) => {
  const users = vault.all('users', '1 = 1 ORDER BY id').map(({ password_hash, totp_secret, ...user }) => user);
  res.render('admin-users', { users, title: 'Accounts' });
});

/** One handler per action. Administrators cannot lock themselves out. */
function accountAction(path, change) {
  router.post(`/admin/users/:id/${path}`, requirePermission('account:manage'), (req, res) => {
    const user = vault.byId('users', Number(req.params.id));
    if (!user) req.flash('error', 'Account not found.');
    else if (user.id === req.user.id) req.flash('error', 'You cannot change your own account here.');
    else {
      const message = vault.transaction(() => {
        const text = change(user);
        sessions.revokeUser(user.id); // the change applies at once, on every device
        accounts.logSecurity(req.user.id, `account.${path}`, text);
        return text;
      });
      req.flash('success', message);
    }
    res.redirect('/admin/users');
  });
}

accountAction('role', (user) => {
  const role = user.role === 'admin' ? 'user' : 'admin';
  vault.update('users', user.id, { role });
  return `${user.email} is now ${role === 'admin' ? 'an administrator' : 'a customer'}.`;
});
accountAction('status', (user) => {
  const status = user.status === 'active' ? 'suspended' : 'active';
  vault.update('users', user.id, { status });
  return `${user.email} is now ${status}.`;
});
accountAction('reset-2fa', (user) => {
  accounts.resetSecondFactor(user.id);
  return `${user.email} will set up a new authenticator at the next login.`;
});

// ---------- Reviews ----------
router.get('/admin/reviews', requirePermission('review:moderate'), (req, res) => {
  const titles = new Map(db.prepare('SELECT id, title FROM workshops').all().map((w) => [w.id, w.title]));
  const people = new Map(vault.all('users').map((u) => [u.id, u]));
  const reviews = vault.all('reviews', '1 = 1 ORDER BY id DESC').map((r) => ({
    ...r, workshop_title: titles.get(r.workshop_id), author: people.get(r.user_id)?.name || 'Unknown', author_email: people.get(r.user_id)?.email || '',
  }));
  res.render('admin-reviews', { reviews, title: 'Reviews' });
});

router.post('/admin/reviews/:id/toggle', requirePermission('review:moderate'), (req, res) => {
  const review = vault.byId('reviews', Number(req.params.id));
  if (!review) req.flash('error', 'Review not found.');
  else {
    const status = review.status === 'visible' ? 'hidden' : 'visible';
    vault.update('reviews', review.id, { status, moderated_by: req.user.email });
    req.flash('success', `Review #${review.id} is now ${status}.`);
  }
  res.redirect('/admin/reviews');
});

// ---------- Keys and integrity ----------
router.get('/admin/security', requirePermission('security:manage'), (req, res) => {
  const names = new Map(vault.all('users').map((u) => [u.id, u.email]));
  res.render('admin-security', {
    keyList: keys.describe(),
    scan: vault.scan(),
    events: vault.all('security_events', '1 = 1 ORDER BY id DESC LIMIT 30').map((e) => ({ ...e, actor: names.get(e.actor_id) || 'System' })),
    permissions: Object.fromEntries(Object.entries(PERMISSIONS).map(([role, set]) => [role, [...set]])),
    title: 'Security',
  });
});

router.post('/admin/security/rotate', requirePermission('security:manage'), (req, res) => {
  try {
    const started = Date.now();
    const count = vault.rotateKeys();
    const summary = `New encryption, integrity and lookup keys are active. ${count} rows were re-encrypted in ${((Date.now() - started) / 1000).toFixed(1)} s.`;
    accounts.logSecurity(req.user.id, 'keys.rotated', summary);
    req.flash('success', summary);
  } catch (err) {
    console.error('[KEYS] Rotation failed:', err.message);
    req.flash('error', err.message);
  }
  res.redirect('/admin/security');
});

router.post('/admin/security/rotate-session', requirePermission('security:manage'), (req, res) => {
  vault.rotateSessionKey();
  accounts.logSecurity(req.user.id, 'keys.session_rotated', 'New session key. Everyone was signed out.');
  sessions.end({ ...req, session: null }, res);
  res.redirect('/login');
});

/** Key distribution: the public halves are available to anyone who wants to encrypt to us. */
router.get('/api/public-keys', (req, res) => {
  res.json(keys.describe().filter((k) => k.public_key && k.status === 'active')
    .map(({ purpose, algorithm, version, public_key, fingerprint }) => ({ purpose, algorithm, version, public_key, fingerprint })));
});

module.exports = router;
