/** The logged-in customer's own profile, sessions, enquiries and reviews. */
const express = require('express');
const db = require('../db');
const accounts = require('../services/accounts');
const bookings = require('../services/bookings');
const passwords = require('../services/passwords');
const sessions = require('../services/sessions');
const vault = require('../services/vault');
const { requirePermission } = require('../services/permissions');

const router = express.Router();
const now = () => new Date().toISOString();

// ---------- Profile ----------
router.get('/account', requirePermission('profile:own'), (req, res) => {
  const { password_hash, totp_secret, ...user } = vault.byId('users', req.user.id);
  res.render('account', {
    user,
    sessions: sessions.listFor(user.id).map((s) => ({ ...s, device: sessions.deviceName(s.user_agent) })),
    currentSessionId: req.session.id,
    bookingCount: db.prepare('SELECT COUNT(*) AS c FROM bookings WHERE user_id = ?').get(user.id).c,
    title: 'Your account',
  });
});

router.post('/account', requirePermission('profile:own'), (req, res) => {
  const { name, phone, company } = req.body;
  if (!name?.trim()) {
    req.flash('error', 'Name cannot be empty.');
  } else {
    vault.update('users', req.user.id, { name: name.trim(), phone: phone || '', company: company || '' });
    req.flash('success', 'Profile updated.');
  }
  res.redirect('/account');
});

router.post('/account/password', requirePermission('profile:own'), async (req, res) => {
  const { current_password, password, confirm_password } = req.body;
  const back = (type, message) => {
    req.flash(type, message);
    return res.redirect('/account');
  };
  // Shares the login throttle, so an open browser cannot be used to guess the password.
  if (accounts.lockState(req.user.email).locked) return back('error', 'Too many failed attempts. Please try again later.');
  const correct = await passwords.verifyPassword(current_password, vault.byId('users', req.user.id).password_hash);
  if (accounts.lockState(req.user.email).locked) return back('error', 'Too many failed attempts. Please try again later.');
  if (!correct) {
    accounts.recordFailure(req.user.email);
    return back('error', 'Your current password is not correct.');
  }
  const strength = passwords.checkPassword(password);
  if (!strength.ok) return back('error', strength.message);
  if (password !== confirm_password) return back('error', 'The two new passwords do not match.');

  await accounts.setPassword(req.user.id, password);
  accounts.clearFailures(req.user.email);
  sessions.revokeUser(req.user.id, req.session.id);
  return back('success', 'Password changed. Your other devices have been signed out.');
});

router.post('/account/sessions/revoke', requirePermission('profile:own'), (req, res) => {
  sessions.revokeUser(req.user.id, req.session.id);
  req.flash('success', 'Signed out of all other devices.');
  res.redirect('/account');
});

router.post('/account/sessions/:id/revoke', requirePermission('profile:own'), (req, res) => {
  const removed = vault.remove('sessions', 'id = ? AND user_id = ?', req.params.id, req.user.id);
  req.flash(removed ? 'success' : 'error', removed ? 'That device has been signed out.' : 'That session was not found.');
  res.redirect('/account');
});

// ---------- Enquiries ----------
const ownEnquiry = (req) => vault.get('eoi_submissions', 'id = ? AND user_id = ?', req.params.id, req.user.id);

router.get('/my-enquiries', requirePermission('enquiry:own'), (req, res) => {
  const titles = bookings.workshopTitles();
  const enquiries = vault
    .all('eoi_submissions', 'user_id = ? ORDER BY id DESC', req.user.id)
    .map((e) => ({ ...e, workshop_title: titles.get(e.workshop_id) }));
  res.render('my-enquiries', { enquiries, title: 'Your enquiries' });
});

router.get('/my-enquiries/:id/edit', requirePermission('enquiry:own'), (req, res) => {
  const enquiry = ownEnquiry(req);
  if (!enquiry || enquiry.status !== 'New') {
    req.flash('error', enquiry ? 'We have already replied to that enquiry, so it can no longer be edited.' : 'Enquiry not found.');
    return res.redirect('/my-enquiries');
  }
  res.render('enquiry-edit', {
    enquiry, workshops: db.prepare("SELECT id, title FROM workshops WHERE status = 'active' OR id = ? ORDER BY workshop_date").all(enquiry.workshop_id),
    title: 'Edit your enquiry',
  });
});

router.post('/my-enquiries/:id/edit', requirePermission('enquiry:own'), (req, res) => {
  const enquiry = ownEnquiry(req);
  const workshop = db.prepare('SELECT id FROM workshops WHERE id = ?').get(req.body.workshop_id || 0);
  if (!enquiry || enquiry.status !== 'New' || !workshop) {
    req.flash('error', 'That enquiry could not be changed.');
    return res.redirect('/my-enquiries');
  }
  vault.update('eoi_submissions', enquiry.id, {
    workshop_id: workshop.id, phone: req.body.phone || '', company: req.body.company || '', message: req.body.message || '', updated_at: now(),
  });
  req.flash('success', 'Enquiry updated.');
  res.redirect('/my-enquiries');
});

// ---------- Reviews ----------
/** Only someone who paid for a seat may review the workshop, once. */
const hasPaid = (userId, workshopId) =>
  vault.all('bookings', "user_id = ? AND workshop_id = ? AND payment_status = 'Paid'", userId, workshopId).length > 0;

router.post('/workshops/:id/review', requirePermission('review:own'), (req, res) => {
  const workshopId = Number(req.params.id);
  const back = (type, message) => {
    req.flash(type, message);
    return res.redirect(`/workshops/${workshopId}#reviews`);
  };
  const rating = Number(req.body.rating);
  const comment = (req.body.comment || '').trim().slice(0, 1500);
  if (!Number.isInteger(rating) || rating < 1 || rating > 5) return back('error', 'Please choose a rating from 1 to 5.');
  if (!comment) return back('error', 'Please write a few words about the workshop.');

  const existing = vault.get('reviews', 'user_id = ? AND workshop_id = ?', req.user.id, workshopId);
  if (existing) {
    vault.update('reviews', existing.id, { rating, comment, updated_at: now() });
    return back('success', 'Your review has been updated.');
  }
  if (!hasPaid(req.user.id, workshopId)) return back('error', 'Only customers with a paid booking can review this workshop.');
  vault.insert('reviews', { user_id: req.user.id, workshop_id: workshopId, status: 'visible', rating, comment });
  return back('success', 'Thank you. Your review has been posted.');
});

/** Everything the workshop page needs to show and edit reviews. */
function reviewsFor(workshopId, user) {
  const reviews = vault.all('reviews', "workshop_id = ? AND status = 'visible' ORDER BY id DESC", workshopId).map((r) => {
    let author = 'Customer';
    try {
      author = vault.byId('users', r.user_id).name.split(' ')[0]; // first name only, in public
    } catch {
      /* a damaged account must not hide the review page */
    }
    return { ...r, author };
  });
  const own = user ? vault.get('reviews', 'user_id = ? AND workshop_id = ?', user.id, workshopId) : null;
  return {
    reviews,
    ownReview: own,
    canReview: Boolean(user && (own || hasPaid(user.id, workshopId))),
    averageRating: reviews.length ? reviews.reduce((sum, r) => sum + r.rating, 0) / reviews.length : null,
  };
}

module.exports = { router, reviewsFor };
