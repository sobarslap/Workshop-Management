const express = require('express');
const path = require('path');

const config = require('./config');
const db = require('./db');
const helpers = require('./helpers');
const keys = require('./services/keys');
const vault = require('./services/vault');
const accounts = require('./services/accounts');
const sessions = require('./services/sessions');
const bookings = require('./services/bookings');
const payments = require('./services/payments');
const mailer = require('./services/mailer');
const { can, requirePermission } = require('./services/permissions');
const accountRoutes = require('./routes/account');
const { hmacSha256 } = require('./crypto-core');

const app = express();

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.set('trust proxy', 1); // correct protocol/host behind a tunnel (ngrok, for IPN)

app.disable('x-powered-by');
app.use((req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    // Booking and reset links carry secrets, so other sites must not see them.
    'Referrer-Policy': 'same-origin',
  });
  next();
});
app.use(express.urlencoded({ extended: false }));
app.use(express.json());
// Every field is one string of limited length. This keeps repeated or nested
// fields out of the handlers and bounds how much one request can encrypt.
app.use((req, res, next) => {
  if (req.body && typeof req.body === 'object') {
    for (const [name, value] of Object.entries(req.body)) {
      req.body[name] = String(Array.isArray(value) ? value[0] : value ?? '').slice(0, 2000);
    }
  } else {
    req.body = {};
  }
  next();
});
app.use(express.static(path.join(__dirname, 'public'), { maxAge: '1h' }));

const gatewayInfo = payments.describe();

// Values and helpers every view can reach.
app.use((req, res, next) => {
  res.locals.currentUser = null; // set after the session is read

  // Flash messages are read lazily, at render time, not here.
  //
  // Reading them eagerly is a subtle trap: a handler that calls
  // req.flash('error', ...) and then res.render(...) in the same request would
  // have its message silently dropped, because locals were already snapshotted
  // before the flash was written. Every validation error on register, login and
  // the workshop form went missing that way. Getters fix it for all of them at
  // once, and each is cached so repeated access in a template is consistent.
  let flashCache = null;
  const readFlash = () => {
    // No session exists yet if the session itself was refused.
    if (!req.flash) return { success: [], error: [], info: [] };
    if (!flashCache) {
      flashCache = {
        success: req.flash('success'),
        error: req.flash('error'),
        info: req.flash('info'),
      };
    }
    return flashCache;
  };
  Object.defineProperties(res.locals, {
    success: { get: () => readFlash().success, enumerable: true, configurable: true },
    error: { get: () => readFlash().error, enumerable: true, configurable: true },
    info: { get: () => readFlash().info, enumerable: true, configurable: true },
  });

  res.locals.title = config.brand.name;
  res.locals.path = req.path;
  res.locals.brand = config.brand;
  res.locals.currency = config.currency;
  res.locals.gateway = gatewayInfo;
  res.locals.seatHoldMinutes = config.seatHoldMinutes;
  Object.assign(res.locals, helpers);
  next();
});

app.use(sessions.middleware);
app.use((req, res, next) => {
  res.locals.currentUser = req.user;
  res.locals.can = (permission) => can(req.user, permission);
  if (req.user) res.set('Cache-Control', 'no-store'); // decrypted pages stay out of shared caches
  next();
});
app.use(sessions.csrfProtection);

app.use(require('./routes/auth'));
app.use(accountRoutes.router);
app.use(require('./routes/admin-security'));

// ============================================================================
// BOOKING ACCESS
// ============================================================================
/**
 * A booking is viewable by its owner, by an admin, or by anyone holding its
 * public token. The token exists because a gateway redirect arrives cross-site,
 * so the session cookie may not come with it.
 */
function authorizeBooking(req, booking) {
  if (!booking) return false;
  if (req.user && (req.user.id === booking.user_id || can(req.user, 'booking:manage'))) return true;
  return Boolean(req.query.t && helpers.safeEqual(req.query.t, booking.public_token));
}

/** Loads the booking in the URL into req.booking, or sends the visitor away. */
function viewableBooking(req, res, next) {
  req.booking = bookings.byId(req.params.bookingId);
  if (authorizeBooking(req, req.booking)) return next();
  return requirePermission('booking:own')(req, res, () => res.redirect('/my-bookings'));
}

/** Same, but only for the customer who made the booking. */
function ownBooking(req, res, next) {
  req.booking = bookings.byId(req.params.bookingId);
  if (req.booking && req.booking.user_id === req.user.id) return next();
  req.flash('error', 'Booking not found.');
  return res.redirect('/my-bookings');
}

async function sendBookingConfirmation(booking) {
  await mailer.sendMail(
    mailer.bookingConfirmation({
      booking,
      formatDate: helpers.formatDate,
      money: helpers.money,
      confirmationUrl: `${config.baseUrl}/booking/${booking.id}/confirmation?t=${booking.public_token}`,
    })
  );
}

// ============================================================================
// HOME
// ============================================================================
app.get('/', (req, res) => {
  const workshops = bookings.listActiveWorkshops().filter((w) => !helpers.isPast(w.workshop_date));
  const stats = {
    upcoming: workshops.length,
    seats: workshops.reduce((sum, w) => sum + Math.max(0, w.seats_remaining), 0),
    delivered: db.prepare("SELECT COUNT(*) AS c FROM bookings WHERE payment_status = 'Paid'").get().c,
  };
  res.render('home', {
    workshops: workshops.slice(0, 3),
    stats,
    title: `${config.brand.name} — ${config.brand.tagline}`,
  });
});

// ============================================================================
// FEATURE 1 — EXPRESSION OF INTEREST
// ============================================================================
app.get('/eoi', (req, res) => {
  res.render('eoi', {
    workshops: bookings.listActiveWorkshops(),
    form: { ...(req.user ? vault.byId('users', req.user.id) : {}), workshop_id: req.query.workshop_id || '' },
    title: 'Express your interest',
  });
});

app.post('/eoi', async (req, res) => {
  const { name, company, email, phone, workshop_id, message } = req.body;

  const fail = (msg) => {
    req.flash('error', msg);
    return res.render('eoi', { workshops: bookings.listActiveWorkshops(), form: req.body, title: 'Express your interest' });
  };

  if (!name || !email || !workshop_id) return fail('Name, email and a workshop of interest are all required.');
  if (!accounts.isEmail(email.trim())) return fail('Please enter a valid email address.');

  const workshop = db.prepare('SELECT * FROM workshops WHERE id = ?').get(workshop_id);
  if (!workshop) return fail('Please choose a workshop from the list.');

  vault.insert('eoi_submissions', {
    user_id: req.user?.id ?? null, workshop_id: workshop.id, status: 'New',
    name: name.trim(), company: company || '', email: email.trim().toLowerCase(), phone: phone || '', message: message || '',
  });

  // FEATURE 2 — automated acknowledgment
  await mailer.sendMail(
    mailer.eoiAcknowledgment({
      name: name.trim(),
      email: email.trim(),
      workshop,
      formatDate: helpers.formatDate,
      money: helpers.money,
      browseUrl: `${config.baseUrl}/workshops`,
    })
  );

  res.render('eoi-success', {
    name: name.trim(),
    email: email.trim(),
    workshop,
    title: 'Interest received',
  });
});

// ============================================================================
// FEATURE 3 — WORKSHOP LISTING
// ============================================================================
app.get('/workshops', (req, res) => {
  let workshops = bookings.listActiveWorkshops();

  const filters = {
    q: (req.query.q || '').trim(),
    level: req.query.level || '',
    availability: req.query.availability || '',
    sort: req.query.sort || 'date',
  };

  if (filters.q) {
    const needle = filters.q.toLowerCase();
    workshops = workshops.filter((w) =>
      [w.title, w.description, w.instructor, w.location].some((field) =>
        String(field || '').toLowerCase().includes(needle)
      )
    );
  }
  if (filters.level) workshops = workshops.filter((w) => w.level === filters.level);
  if (filters.availability === 'available') workshops = workshops.filter((w) => w.seats_remaining > 0);
  if (filters.availability === 'limited') {
    workshops = workshops.filter((w) => w.seats_remaining > 0 && w.seats_remaining / w.capacity <= 0.25);
  }

  if (filters.sort === 'price-asc') workshops.sort((a, b) => a.price - b.price);
  else if (filters.sort === 'price-desc') workshops.sort((a, b) => b.price - a.price);
  else if (filters.sort === 'seats') workshops.sort((a, b) => b.seats_remaining - a.seats_remaining);

  const levels = db
    .prepare("SELECT DISTINCT level FROM workshops WHERE status = 'active' AND level IS NOT NULL AND level <> '' ORDER BY level")
    .all()
    .map((r) => r.level);

  res.render('workshops', { workshops, filters, levels, title: 'Upcoming workshops' });
});

app.get('/workshops/:id', (req, res) => {
  bookings.releaseExpiredHolds();
  const workshop = bookings.getWorkshop(req.params.id);
  if (!workshop || workshop.status !== 'active') {
    return res.status(404).render('error', { code: 404, message: 'That workshop could not be found.', title: 'Not found' });
  }

  const existing = req.user ? bookings.activeFor(req.user.id, workshop.id) : null;
  const related = bookings.relatedWorkshops(workshop.id);

  res.render('workshop-detail', {
    workshop, existing, related, ...accountRoutes.reviewsFor(workshop.id, req.user), title: workshop.title,
  });
});

// ============================================================================
// FEATURE 4/5 — BOOKING FLOW (login required)
// ============================================================================
// Step 1 — confirm attendee details
app.get('/book/:workshopId', requirePermission('booking:own'), (req, res) => {
  bookings.releaseExpiredHolds();
  const workshop = bookings.getWorkshop(req.params.workshopId);
  if (!workshop || workshop.status !== 'active') {
    req.flash('error', 'That workshop is no longer available.');
    return res.redirect('/workshops');
  }
  if (helpers.isPast(workshop.workshop_date)) {
    req.flash('error', 'That workshop date has already passed.');
    return res.redirect('/workshops');
  }

  // Send the user back to an existing booking rather than creating a duplicate.
  const existing = bookings.activeFor(req.user.id, workshop.id);

  if (existing) {
    if (existing.payment_status === 'Paid') {
      req.flash('info', 'You have already booked and paid for this workshop.');
      return res.redirect(`/booking/${existing.id}/confirmation`);
    }
    req.flash('info', 'You already have a seat on hold here — just complete the payment.');
    return res.redirect(`/booking/${existing.id}/pay`);
  }

  if (workshop.seats_remaining <= 0) {
    req.flash('error', 'Sorry, this workshop is fully booked.');
    return res.redirect(`/workshops/${workshop.id}`);
  }

  const { name, email, phone, company } = vault.byId('users', req.user.id);
  res.render('book', { workshop, form: { name, email, phone, company }, title: `Book: ${workshop.title}` });
});

// Step 2 — reserve the seat, then move to payment
app.post('/book/:workshopId', requirePermission('booking:own'), (req, res) => {
  bookings.releaseExpiredHolds();
  const workshop = bookings.getWorkshop(req.params.workshopId);
  if (!workshop || workshop.status !== 'active') {
    req.flash('error', 'That workshop is no longer available.');
    return res.redirect('/workshops');
  }

  const { attendee_name, attendee_email, attendee_phone, attendee_company, attendee_notes } = req.body;
  if (!attendee_name || !attendee_email) {
    req.flash('error', 'The attendee name and email are required.');
    return res.redirect(`/book/${workshop.id}`);
  }
  if (!accounts.isEmail(attendee_email.trim())) {
    req.flash('error', 'Please enter a valid attendee email address.');
    return res.redirect(`/book/${workshop.id}`);
  }

  // FEATURE 6 — capacity enforcement, applied atomically at write time.
  const result = bookings.reserveSeat(workshop.id, req.user.id, {
    name: attendee_name.trim(),
    email: attendee_email.trim().toLowerCase(),
    phone: attendee_phone,
    company: attendee_company,
    notes: attendee_notes,
  }, payments.activeName);

  if (!result.ok) {
    req.flash('error', result.reason);
    return res.redirect(`/workshops/${workshop.id}`);
  }

  payments.logEvent(result.bookingId, 'booking.created', `Seat held for ${config.seatHoldMinutes} minutes`);
  res.redirect(`/booking/${result.bookingId}/pay`);
});

// Step 3 — payment page
app.get('/booking/:bookingId/pay', viewableBooking, (req, res) => {
  const { booking } = req;

  if (booking.payment_status === 'Paid') return res.redirect(`/booking/${booking.id}/confirmation`);

  res.render('pay', { booking, title: 'Complete your payment' });
});

// Step 4 — hand the customer to the gateway
app.post('/booking/:bookingId/checkout', requirePermission('booking:own'), ownBooking, async (req, res) => {
  const { booking } = req;
  if (booking.payment_status === 'Paid') return res.redirect(`/booking/${booking.id}/confirmation`);

  // A retry after a failed / cancelled / expired attempt needs a fresh
  // transaction id, and has to re-check that a seat is still free.
  if (booking.payment_status !== 'Pending') {
    bookings.releaseExpiredHolds();
    const workshop = bookings.getWorkshop(booking.workshop_id);
    if (!workshop || workshop.status !== 'active' || workshop.seats_remaining <= 0) {
      req.flash('error', 'This workshop is no longer available to book.');
      return res.redirect('/workshops');
    }
    bookings.update(booking.id, {
      payment_status: 'Pending',
      payment_note: null,
      tran_id: helpers.generateTranId(),
      created_at: new Date().toISOString(), // the seat hold starts again
    });
    payments.logEvent(booking.id, 'payment.retry', 'Customer restarted a failed or expired payment');
  }

  const fresh = bookings.byId(booking.id);
  bookings.update(fresh.id, { attempts: fresh.attempts + 1 });

  try {
    const checkout = await payments.createSession({
      bookingId: fresh.id,
      tranId: fresh.tran_id,
      amount: fresh.amount,
      currency: fresh.currency,
      productName: `${fresh.title} — ${fresh.workshop_date}`,
      successUrl: `${config.baseUrl}/payment/success?sig=${callbackSignature(fresh.tran_id)}`,
      failUrl: `${config.baseUrl}/payment/fail?sig=${callbackSignature(fresh.tran_id)}`,
      cancelUrl: `${config.baseUrl}/payment/cancel?sig=${callbackSignature(fresh.tran_id)}`,
      ipnUrl: `${config.baseUrl}/payment/ipn?sig=${callbackSignature(fresh.tran_id)}`,
      callbackUrl: `${config.baseUrl}/payment/bkash/callback`, // bKash uses one URL
      customer: {
        name: fresh.attendee_name,
        email: fresh.attendee_email,
        phone: fresh.attendee_phone,
        address: fresh.attendee_company || 'N/A',
      },
    });

    bookings.update(fresh.id, {
      session_key: checkout.sessionKey || null,
      payment_id: checkout.paymentId || null,
      gateway: payments.activeName,
    });
    payments.logEvent(fresh.id, 'payment.session_created', `Redirecting to ${payments.active.label}`, checkout.raw);

    console.log(`[PAY] Session created for ${fresh.tran_id} via ${payments.active.label}`);
    return res.redirect(checkout.redirectUrl);
  } catch (err) {
    console.error('[PAY] Session initiation failed:', err.message);
    bookings.update(fresh.id, { payment_note: `Gateway error: ${err.message}` });
    payments.logEvent(fresh.id, 'payment.session_failed', err.message);
    req.flash('error', `Could not start the payment session. ${err.message}`);
    return res.redirect(`/booking/${fresh.id}/pay`);
  }
});

// ============================================================================
// BUILT-IN SANDBOX GATEWAY (only reachable when PAYMENT_GATEWAY=sandbox)
// ============================================================================
// These routes stand in for the hosted checkout page a real provider would
// serve. They live behind the same redirect/verify contract as SSLCommerz.
const sandboxSession = (key) => vault.get('sandbox_sessions', 'session_lookup = ?', vault.lookup(key));

/** Sends the browser to the merchant URL given at checkout, with the gateway's fields added. */
function returnToMerchant(res, merchantUrl, fields) {
  const url = new URL(merchantUrl);
  Object.entries(fields).forEach(([name, value]) => url.searchParams.set(name, value));
  return res.redirect(`${url.pathname}${url.search}`);
}

app.get('/sandbox-gateway/:sessionKey', (req, res) => {
  const sess = sandboxSession(req.params.sessionKey);
  if (!sess) {
    return res.status(404).render('error', { code: 404, message: 'That payment session does not exist.', title: 'Session not found' });
  }
  if (sess.status !== 'CREATED') return returnToMerchant(res, sess.success_url, { tran_id: sess.tran_id, val_id: sess.val_id || '' });
  res.render('sandbox-gateway', { session: sess, layout: false, title: 'Secure Checkout' });
});

app.post('/sandbox-gateway/:sessionKey', async (req, res) => {
  // Simulated network latency so the demo behaves like a real redirect.
  if (config.sandbox.latencyMs > 0) {
    await new Promise((resolve) => setTimeout(resolve, config.sandbox.latencyMs));
  }

  const sess = sandboxSession(req.params.sessionKey);
  if (!sess) return res.status(404).send('Unknown session');
  // A finished session cannot be replayed into a different outcome.
  if (sess.status !== 'CREATED') return returnToMerchant(res, sess.success_url, { tran_id: sess.tran_id, val_id: sess.val_id || '' });

  const finish = (fields) => vault.update('sandbox_sessions', sess.id, { ...fields, completed_at: new Date().toISOString() });

  if (req.body.action === 'cancel') {
    finish({ status: 'CANCELLED' });
    return returnToMerchant(res, sess.cancel_url, { tran_id: sess.tran_id });
  }
  if (req.body.action === 'fail') {
    finish({ status: 'FAILED' });
    return returnToMerchant(res, sess.fail_url, { tran_id: sess.tran_id, error: 'Issuing bank declined the transaction' });
  }

  const valId = `SBXVAL-${helpers.generateToken(10).toUpperCase()}`;
  finish({
    status: 'VALID', val_id: valId, card_type: (req.body.method || 'Visa').slice(0, 30),
    bank_tran_id: `SBXBNK-${helpers.generateToken(5).toUpperCase()}`,
  });
  return returnToMerchant(res, sess.success_url, { tran_id: sess.tran_id, val_id: valId, status: 'VALID' });
});

// ============================================================================
// GATEWAY CALLBACKS
// ============================================================================
// These are deliberately NOT behind requireLogin: the request arrives
// cross-site, so the session cookie may not be attached. The booking is found
// by tran_id / paymentID instead, and every success is verified
// server-to-server before anything is marked Paid.
//
// Verification proves a success. Nothing proves a cancellation or a failure, so
// those are believed only when the caller knows a secret of this checkout: our
// signature in the return URL, or the payment ID that bKash issued.
const callbackSignature = (tranId) => hmacSha256(keys.secret('session'), `callback:${tranId}`).toString('hex');

function isOurCheckout(booking, payload) {
  if (payload.sig && helpers.safeEqual(payload.sig, callbackSignature(booking.tran_id))) return true;
  return Boolean(payload.paymentID && booking.payment_id && helpers.safeEqual(payload.paymentID, booking.payment_id));
}

/** Gateway fields worth keeping. Everything else in a response is dropped, not stored. */
const ARCHIVED = ['status', 'tran_id', 'val_id', 'bank_tran_id', 'card_type', 'amount', 'currency', 'error',
  'paymentID', 'trxID', 'transactionStatus', 'merchantInvoiceNumber', 'statusMessage'];
const summarise = (raw) => Object.fromEntries(ARCHIVED.filter((k) => raw?.[k] != null).map((k) => [k, String(raw[k]).slice(0, 120)]));

async function handleGatewayReturn(req, res, outcome, booking, payload) {
  if (!booking) {
    console.warn(`[PAY] ${outcome} callback could not be matched to a booking`);
    return res.status(404).render('payment-result', {
      booking: null,
      outcome: 'error',
      reason: 'We could not match this payment to a booking. Please contact support with your transaction reference.',
      title: 'Payment problem',
    });
  }

  const trusted = isOurCheckout(booking, payload);
  const refuse = () => {
    console.warn(`[PAY] Unsigned ${outcome} callback ignored for booking ${booking.id}`);
    return res.status(400).render('payment-result', {
      booking: null, outcome: 'error', reason: 'We could not confirm that message with the payment gateway, so nothing was changed.', title: 'Payment problem',
    });
  };

  // ----- customer bailed out or the gateway declined -----
  if (outcome === 'cancel' || outcome === 'fail') {
    if (!trusted) return refuse();
    if (booking.payment_status !== 'Paid') {
      bookings.update(booking.id, {
        payment_status: outcome === 'cancel' ? 'Cancelled' : 'Failed',
        payment_note:
          outcome === 'cancel'
            ? 'Payment was cancelled at the gateway.'
            : `Payment failed at the gateway${payload.error ? `: ${payload.error}` : '.'}`,
      });
      payments.logEvent(booking.id, `payment.${outcome}`, payload.error || null, summarise(payload));
    }
    return res.redirect(`/booking/${booking.id}/payment-result?t=${booking.public_token}`);
  }

  // ----- success claimed; verify it before believing it -----
  if (booking.payment_status === 'Paid') {
    // The private link goes only to a caller from this checkout. Anyone else has to log in.
    return res.redirect(`/booking/${booking.id}/confirmation${trusted ? `?t=${booking.public_token}` : ''}`);
  }

  try {
    const check = await payments.verify({ booking, payload });

    if (!check.ok) {
      if (!trusted) return refuse();
      console.warn(`[PAY] Verification rejected for ${booking.tran_id}: ${check.reason}`);
      bookings.update(booking.id, {
        payment_status: 'Failed',
        payment_note: `Verification failed — ${check.reason}`,
        val_id: payload.val_id || null,
      });
      payments.logEvent(booking.id, 'payment.verification_failed', check.reason, summarise(check.raw));
      return res.redirect(`/booking/${booking.id}/payment-result?t=${booking.public_token}`);
    }

    // Overselling guard: if the seat count somehow passed capacity while this
    // customer was at the gateway, keep the payment but flag it for an admin
    // rather than silently refusing money that has already moved.
    const workshop = db.prepare('SELECT * FROM workshops WHERE id = ?').get(booking.workshop_id);
    const paidSeats = db
      .prepare("SELECT COUNT(*) AS c FROM bookings WHERE workshop_id = ? AND payment_status = 'Paid'")
      .get(workshop.id).c;
    const oversold = paidSeats >= workshop.capacity;

    bookings.update(booking.id, {
      payment_status: 'Paid',
      paid_at: new Date().toISOString(),
      val_id: check.details.val_id || null,
      bank_tran_id: check.details.bank_tran_id || null,
      card_type: check.details.card_type || null,
      payment_note: oversold ? 'Paid, but capacity was already reached — needs admin review.' : null,
    });
    payments.logEvent(booking.id, 'payment.paid', check.details.bank_tran_id, summarise(check.raw));

    const updated = bookings.byId(booking.id);
    console.log(`[PAY] Payment verified for ${updated.tran_id} (${updated.card_type || 'unknown method'})`);
    await sendBookingConfirmation(updated);

    return res.redirect(`/booking/${updated.id}/confirmation?t=${updated.public_token}`);
  } catch (err) {
    // The verification call itself failed (network, credentials). We must not
    // trust the redirect on its own, so the booking stays Pending for an admin.
    console.error('[PAY] Verification request failed:', err.message);
    if (!trusted) return refuse();
    bookings.update(booking.id, {
      payment_note: `Awaiting verification — the check could not be completed: ${err.message}`,
      val_id: payload.val_id || null,
    });
    payments.logEvent(booking.id, 'payment.verification_error', err.message, summarise(payload));
    return res.redirect(`/booking/${booking.id}/payment-result?t=${booking.public_token}&pending=1`);
  }
}

function payloadOf(req) {
  return { ...req.query, ...req.body };
}

app.all('/payment/success', (req, res) => {
  const payload = payloadOf(req);
  return handleGatewayReturn(req, res, 'success', payload.tran_id ? bookings.byTranId(payload.tran_id) : null, payload);
});
app.all('/payment/fail', (req, res) => {
  const payload = payloadOf(req);
  return handleGatewayReturn(req, res, 'fail', payload.tran_id ? bookings.byTranId(payload.tran_id) : null, payload);
});
app.all('/payment/cancel', (req, res) => {
  const payload = payloadOf(req);
  return handleGatewayReturn(req, res, 'cancel', payload.tran_id ? bookings.byTranId(payload.tran_id) : null, payload);
});

// bKash returns to a single callbackURL and puts the result in ?status=
app.all('/payment/bkash/callback', (req, res) => {
  const payload = payloadOf(req);
  const booking = payload.paymentID ? bookings.byPaymentId(payload.paymentID) : null;
  const status = String(payload.status || '').toLowerCase();
  const outcome = status === 'cancel' ? 'cancel' : status === 'failure' ? 'fail' : 'success';
  return handleGatewayReturn(req, res, outcome, booking, payload);
});

// Instant Payment Notification — server-to-server, no browser involved. Needs a
// publicly reachable BASE_URL (an ngrok tunnel, for example) to actually fire.
app.post('/payment/ipn', async (req, res) => {
  const payload = payloadOf(req);
  const booking = payload.tran_id
    ? bookings.byTranId(payload.tran_id)
    : payload.paymentID
      ? bookings.byPaymentId(payload.paymentID)
      : null;

  if (!booking) return res.status(404).send('Unknown transaction');

  console.log(`[IPN] ${payload.tran_id || payload.paymentID} status=${payload.status}`);
  const trusted = isOurCheckout(booking, payload);
  if (trusted) payments.logEvent(booking.id, 'payment.ipn', payload.status, summarise(payload));

  if (booking.payment_status === 'Paid') return res.send('Already processed');

  try {
    const check = await payments.verify({ booking, payload });
    if (check.ok) {
      bookings.update(booking.id, {
        payment_status: 'Paid',
        paid_at: new Date().toISOString(),
        val_id: check.details.val_id || null,
        bank_tran_id: check.details.bank_tran_id || null,
        card_type: check.details.card_type || null,
        payment_note: 'Confirmed via IPN.',
      });
      payments.logEvent(booking.id, 'payment.paid', 'via IPN', summarise(check.raw));
      await sendBookingConfirmation(bookings.byId(booking.id));
    } else if (trusted) {
      bookings.update(booking.id, {
        payment_status: 'Failed',
        payment_note: `IPN verification failed — ${check.reason}`,
      });
      payments.logEvent(booking.id, 'payment.verification_failed', check.reason, summarise(check.raw));
    }
  } catch (err) {
    console.error('[IPN] Verification failed:', err.message);
    return res.status(500).send('Validation error');
  }

  res.send('OK');
});

// ============================================================================
// RESULT PAGES
// ============================================================================
app.get('/booking/:bookingId/payment-result', viewableBooking, (req, res) => {
  const { booking } = req;

  res.render('payment-result', {
    booking,
    outcome: req.query.pending === '1' ? 'pending' : booking.payment_status.toLowerCase(),
    reason: booking.payment_note,
    title: 'Payment result',
  });
});

app.get('/booking/:bookingId/confirmation', viewableBooking, (req, res) => {
  const { booking } = req;
  res.render('confirmation', { booking, title: 'Booking confirmation' });
});

/** Printable receipt — the browser's own "Save as PDF" turns this into a PDF. */
app.get('/booking/:bookingId/receipt', viewableBooking, (req, res) => {
  const { booking } = req;
  res.render('receipt', { booking, title: `Receipt ${booking.tran_id}` });
});

// ============================================================================
// MY BOOKINGS
// ============================================================================
app.get('/my-bookings', requirePermission('booking:own'), (req, res) => {
  bookings.releaseExpiredHolds();
  const list = bookings.forUser(req.user.id);

  const summary = {
    total: list.length,
    paid: list.filter((b) => b.payment_status === 'Paid').length,
    pending: list.filter((b) => b.payment_status === 'Pending').length,
    spent: list.filter((b) => b.payment_status === 'Paid').reduce((sum, b) => sum + Number(b.amount || 0), 0),
  };

  res.render('my-bookings', { bookings: list, summary, title: 'Your bookings' });
});

app.post('/booking/:bookingId/release', requirePermission('booking:own'), ownBooking, async (req, res) => {
  const { booking } = req;
  if (booking.payment_status !== 'Pending') {
    req.flash('error', 'Only unpaid bookings can be cancelled here. Contact us about a paid booking.');
    return res.redirect('/my-bookings');
  }

  bookings.update(booking.id, {
    payment_status: 'Cancelled',
    payment_note: 'Cancelled by the customer before payment.',
  });
  payments.logEvent(booking.id, 'booking.cancelled', 'Customer released the seat');

  await mailer.sendMail(
    mailer.bookingCancelled({
      booking: bookings.byId(booking.id),
      formatDate: helpers.formatDate,
      reason: 'You cancelled this booking before payment, so the seat has been released.',
    })
  );

  req.flash('success', 'Booking cancelled — the seat has been released.');
  res.redirect('/my-bookings');
});

// ============================================================================
// ADMIN
// ============================================================================
// Private fields are ciphertext in the database, so SQL narrows by the readable
// columns and the text search runs on the decrypted rows.
function adminBookings(filters) {
  const people = new Map(vault.all('users').map((u) => [u.id, u]));
  const workshops = new Map(db.prepare('SELECT * FROM workshops').all().map((w) => [w.id, w]));
  const conditions = ['1 = 1'];
  const params = [];
  if (filters.workshop_id) {
    conditions.push('workshop_id = ?');
    params.push(filters.workshop_id);
  }
  if (filters.status) {
    conditions.push('payment_status = ?');
    params.push(filters.status);
  }

  const needle = filters.q.toLowerCase();
  return vault
    .all('bookings', `${conditions.join(' AND ')} ORDER BY created_at DESC, id DESC`, ...params)
    .map((b) => {
      const { title, workshop_date, capacity } = workshops.get(b.workshop_id);
      const person = people.get(b.user_id);
      return { ...b, title, workshop_date, capacity, user_name: person?.name || 'Unknown', user_email: person?.email || '', user_phone: person?.phone || '' };
    })
    .filter((b) => !filters.date || b.workshop_date === filters.date)
    .filter((b) => !filters.from || b.workshop_date >= filters.from)
    .filter((b) => !filters.to || b.workshop_date <= filters.to)
    .filter((b) => !needle || [b.attendee_name, b.attendee_email, b.tran_id, b.user_name, b.attendee_company]
      .some((field) => String(field || '').toLowerCase().includes(needle)));
}

function adminEnquiries() {
  const titles = new Map(db.prepare('SELECT id, title FROM workshops').all().map((w) => [w.id, w.title]));
  return vault.all('eoi_submissions', '1 = 1 ORDER BY id DESC').map((e) => ({ ...e, workshop_title: titles.get(e.workshop_id) }));
}

/** Spreadsheet programs run cells that start with = + - @, so those are defused. */
function csvCell(value) {
  const text = String(value ?? '');
  return `"${(/^[=+\-@\t\r]/.test(text) ? `'${text}` : text).replace(/"/g, '""')}"`;
}

function readFilters(req) {
  return {
    workshop_id: req.query.workshop_id || '',
    date: req.query.date || '',
    status: req.query.status || '',
    from: req.query.from || '',
    to: req.query.to || '',
    q: (req.query.q || '').trim(),
  };
}

app.get('/admin/dashboard', requirePermission('booking:manage'), (req, res) => {
  const released = bookings.releaseExpiredHolds();
  if (released) console.log(`[CAPACITY] Released ${released} expired seat hold(s).`);

  const filters = readFilters(req);
  const list = adminBookings(filters);
  const workshops = bookings.listAllWorkshops();

  const eois = adminEnquiries();

  const stats = {
    totalBookings: db.prepare('SELECT COUNT(*) AS c FROM bookings').get().c,
    paidBookings: db.prepare("SELECT COUNT(*) AS c FROM bookings WHERE payment_status = 'Paid'").get().c,
    pendingBookings: db.prepare("SELECT COUNT(*) AS c FROM bookings WHERE payment_status = 'Pending'").get().c,
    failedBookings: db.prepare("SELECT COUNT(*) AS c FROM bookings WHERE payment_status IN ('Failed','Cancelled','Expired')").get().c,
    revenue: vault.all('bookings', "payment_status = 'Paid'").reduce((sum, b) => sum + Number(b.amount || 0), 0),
    eoiCount: db.prepare('SELECT COUNT(*) AS c FROM eoi_submissions').get().c,
    newEoi: db.prepare("SELECT COUNT(*) AS c FROM eoi_submissions WHERE status = 'New'").get().c,
    users: db.prepare("SELECT COUNT(*) AS c FROM users WHERE role = 'user'").get().c,
    activeWorkshops: db.prepare("SELECT COUNT(*) AS c FROM workshops WHERE status = 'active'").get().c,
  };

  // Conversion: paid bookings as a share of every booking ever started.
  stats.conversion = stats.totalBookings ? Math.round((stats.paidBookings / stats.totalBookings) * 100) : 0;

  const workshopDates = db.prepare('SELECT DISTINCT workshop_date FROM workshops ORDER BY workshop_date').all().map((r) => r.workshop_date);

  res.render('admin-dashboard', {
    bookings: list,
    workshops,
    workshopDates,
    eois,
    stats,
    filters,
    tab: req.query.tab || 'bookings',
    title: 'Admin dashboard',
  });
});

app.get('/admin/bookings/:id', requirePermission('booking:manage'), (req, res) => {
  const booking = bookings.byId(req.params.id);
  if (!booking) return res.status(404).render('error', { code: 404, message: 'Booking not found.', title: 'Not found' });

  const person = vault.byId('users', booking.user_id);
  res.render('admin-booking-detail', {
    booking: { ...booking, user_name: person.name, user_email: person.email, user_phone: person.phone },
    events: payments.eventsFor(booking.id),
    title: `Booking #${booking.id}`,
  });
});

app.get('/admin/bookings.csv', requirePermission('booking:manage'), (req, res) => {
  const rows = adminBookings(readFilters(req));

  const header = [
    'Booking ID', 'Transaction ID', 'Attendee', 'Email', 'Phone', 'Company',
    'Workshop', 'Date', 'Amount', 'Currency', 'Payment Status', 'Gateway',
    'Bank Transaction ID', 'Paid At', 'Booked At',
  ];
  const csv = [
    header.join(','),
    ...rows.map((b) =>
      [
        b.id, b.tran_id, b.attendee_name || b.user_name, b.attendee_email || b.user_email,
        b.attendee_phone, b.attendee_company, b.title, b.workshop_date, b.amount,
        b.currency, b.payment_status, b.gateway, b.bank_tran_id, b.paid_at, b.created_at,
      ]
        .map(csvCell)
        .join(',')
    ),
  ].join('\n');

  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="workshop-registrations.csv"');
  res.send('\uFEFF' + csv); // BOM so Excel reads UTF-8 correctly
});

app.post('/admin/bookings/:id/status', requirePermission('booking:manage'), async (req, res) => {
  const allowed = ['Pending', 'Paid', 'Failed', 'Cancelled', 'Expired', 'Refunded'];
  const status = req.body.payment_status;
  if (!allowed.includes(status)) {
    req.flash('error', 'That is not a valid payment status.');
    return res.redirect('/admin/dashboard');
  }

  const booking = bookings.byId(req.params.id);
  if (!booking) {
    req.flash('error', 'Booking not found.');
    return res.redirect('/admin/dashboard');
  }

  bookings.update(booking.id, {
    payment_status: status,
    payment_note: `Set to ${status} manually by ${req.user.email}`,
    paid_at: status === 'Paid' ? booking.paid_at || new Date().toISOString() : null,
    ...(status === 'Pending' ? { created_at: new Date().toISOString() } : {}), // otherwise the hold would expire at once
    refunded_at: status === 'Refunded' ? new Date().toISOString() : null,
  });
  payments.logEvent(booking.id, 'admin.status_change', `${booking.payment_status} → ${status} by ${req.user.email}`);

  req.flash('success', `Booking #${booking.id} marked as ${status}.`);
  res.redirect(req.get('Referer') || '/admin/dashboard');
});

app.post('/admin/bookings/:id/refund', requirePermission('booking:manage'), async (req, res) => {
  const booking = bookings.byId(req.params.id);
  if (!booking || booking.payment_status !== 'Paid') {
    req.flash('error', 'Only a paid booking can be refunded.');
    return res.redirect('/admin/dashboard');
  }

  let note = 'Refunded manually by an administrator.';
  try {
    const result = await payments.refund({ booking });
    note = result.ok ? `Refunded via ${payments.active.label}${result.refundId ? ` (${result.refundId})` : ''}` : `Gateway refund unavailable: ${result.reason}`;
  } catch (err) {
    note = `Gateway refund failed (${err.message}) — recorded as refunded manually.`;
  }

  bookings.update(booking.id, {
    payment_status: 'Refunded',
    refunded_at: new Date().toISOString(),
    payment_note: note,
  });
  payments.logEvent(booking.id, 'admin.refund', note);

  await mailer.sendMail(
    mailer.bookingCancelled({
      booking: bookings.byId(booking.id),
      formatDate: helpers.formatDate,
      reason: 'Your booking has been refunded. The seat has been released.',
    })
  );

  req.flash('success', `Booking #${booking.id} refunded. ${note}`);
  res.redirect(req.get('Referer') || '/admin/dashboard');
});

// ---------- EOI management ----------
app.post('/admin/eoi/:id/status', requirePermission('enquiry:manage'), (req, res) => {
  const allowed = ['New', 'Contacted', 'Converted', 'Closed'];
  if (!allowed.includes(req.body.status)) {
    req.flash('error', 'That is not a valid status.');
    return res.redirect('/admin/dashboard?tab=eoi');
  }
  const enquiry = vault.byId('eoi_submissions', req.params.id);
  if (!enquiry) {
    req.flash('error', 'Enquiry not found.');
    return res.redirect('/admin/dashboard?tab=eoi');
  }
  vault.update('eoi_submissions', enquiry.id, {
    status: req.body.status, handled_by: req.user.email, handled_at: new Date().toISOString(),
  });
  req.flash('success', `Enquiry #${req.params.id} marked as ${req.body.status}.`);
  res.redirect(req.get('Referer') || '/admin/dashboard?tab=eoi');
});

app.get('/admin/eoi.csv', requirePermission('enquiry:manage'), (req, res) => {
  const rows = adminEnquiries();
  const csv = [
    ['ID', 'Name', 'Company', 'Email', 'Phone', 'Workshop', 'Message', 'Status', 'Submitted'].join(','),
    ...rows.map((r) =>
      [r.id, r.name, r.company, r.email, r.phone, r.workshop_title, r.message, r.status, r.created_at].map(csvCell).join(',')
    ),
  ].join('\n');

  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="expressions-of-interest.csv"');
  res.send('\uFEFF' + csv);
});

// ---------- Workshop CRUD ----------
app.get('/admin/workshops/new', requirePermission('workshop:manage'), (req, res) => {
  res.render('admin-workshop-form', { workshop: null, title: 'New workshop' });
});

function readWorkshopForm(body) {
  return {
    title: (body.title || '').trim(),
    description: body.description || '',
    workshop_date: body.workshop_date || '',
    capacity: Number(body.capacity),
    price: Number(body.price),
    location: body.location || '',
    instructor: body.instructor || '',
    start_time: body.start_time || '',
    end_time: body.end_time || '',
    level: body.level || '',
  };
}

function validateWorkshop(data) {
  if (!data.title) return 'A title is required.';
  if (!data.workshop_date) return 'A date is required.';
  if (!Number.isFinite(data.capacity) || data.capacity < 1) return 'Capacity must be at least 1.';
  if (!Number.isFinite(data.price) || data.price < 0) return 'Price must be zero or more.';
  if (data.start_time && data.end_time && data.end_time <= data.start_time) return 'The end time must be after the start time.';
  return null;
}

app.post('/admin/workshops/new', requirePermission('workshop:manage'), (req, res) => {
  const data = readWorkshopForm(req.body);
  const problem = validateWorkshop(data);
  if (problem) {
    req.flash('error', problem);
    return res.render('admin-workshop-form', { workshop: { ...data, id: null }, title: 'New workshop' });
  }

  db.prepare(
    `INSERT INTO workshops (title, description, workshop_date, capacity, price, location, instructor, start_time, end_time, level, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)`
  ).run(
    data.title, data.description, data.workshop_date, data.capacity, data.price,
    data.location, data.instructor, data.start_time, data.end_time, data.level
  );

  req.flash('success', `"${data.title}" has been published.`);
  res.redirect('/admin/dashboard?tab=workshops');
});

app.get('/admin/workshops/:id/edit', requirePermission('workshop:manage'), (req, res) => {
  const workshop = bookings.getWorkshop(req.params.id);
  if (!workshop) return res.redirect('/admin/dashboard?tab=workshops');
  res.render('admin-workshop-form', { workshop, title: `Edit: ${workshop.title}` });
});

app.post('/admin/workshops/:id/edit', requirePermission('workshop:manage'), (req, res) => {
  const workshop = bookings.getWorkshop(req.params.id);
  if (!workshop) return res.redirect('/admin/dashboard?tab=workshops');

  const data = readWorkshopForm(req.body);
  const problem = validateWorkshop(data);
  if (problem) {
    req.flash('error', problem);
    return res.redirect(`/admin/workshops/${workshop.id}/edit`);
  }

  // Capacity can never be cut below the seats already committed, or the
  // remaining-seat count would go negative and the listing would lie.
  const taken = bookings.seatsTaken(workshop.id);
  if (data.capacity < taken) {
    req.flash('error', `Capacity cannot go below the ${taken} seat(s) already booked.`);
    return res.redirect(`/admin/workshops/${workshop.id}/edit`);
  }

  db.prepare(
    `UPDATE workshops SET title = ?, description = ?, workshop_date = ?, capacity = ?, price = ?,
            location = ?, instructor = ?, start_time = ?, end_time = ?, level = ?
      WHERE id = ?`
  ).run(
    data.title, data.description, data.workshop_date, data.capacity, data.price,
    data.location, data.instructor, data.start_time, data.end_time, data.level, workshop.id
  );

  req.flash('success', `"${data.title}" updated.`);
  res.redirect('/admin/dashboard?tab=workshops');
});

app.post('/admin/workshops/:id/cancel', requirePermission('workshop:manage'), async (req, res) => {
  const workshop = bookings.getWorkshop(req.params.id);
  if (!workshop) return res.redirect('/admin/dashboard?tab=workshops');

  db.prepare("UPDATE workshops SET status = 'cancelled' WHERE id = ?").run(workshop.id);

  // Everyone holding a seat needs to be told, not just quietly dropped.
  const affected = bookings.holding(workshop.id);
  for (const booking of affected) {
    await mailer.sendMail(mailer.workshopCancelled({ booking, formatDate: helpers.formatDate }));
    payments.logEvent(booking.id, 'workshop.cancelled', 'Organiser cancelled the workshop');
  }

  req.flash('success', `"${workshop.title}" cancelled and pulled from the public listing. ${affected.length} attendee(s) notified.`);
  res.redirect('/admin/dashboard?tab=workshops');
});

app.post('/admin/workshops/:id/reactivate', requirePermission('workshop:manage'), (req, res) => {
  db.prepare("UPDATE workshops SET status = 'active' WHERE id = ?").run(req.params.id);
  req.flash('success', 'Workshop re-activated and back on the public listing.');
  res.redirect('/admin/dashboard?tab=workshops');
});

app.get('/admin/workshops/:id/attendees.csv', requirePermission('booking:manage'), (req, res) => {
  const workshop = bookings.getWorkshop(req.params.id);
  if (!workshop) return res.redirect('/admin/dashboard?tab=workshops');

  const rows = bookings.holding(workshop.id).sort((a, b) => a.attendee_name.localeCompare(b.attendee_name));

  const csv = [
    ['Attendee', 'Email', 'Phone', 'Company', 'Payment Status', 'Reference', 'Notes'].join(','),
    ...rows.map((b) =>
      [b.attendee_name, b.attendee_email, b.attendee_phone, b.attendee_company, b.payment_status, b.tran_id, b.attendee_notes]
        .map(csvCell)
        .join(',')
    ),
  ].join('\n');

  const slug = workshop.title.toLowerCase().replace(/[^a-z0-9]+/g, '-');
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="attendees-${slug}-${workshop.workshop_date}.csv"`);
  res.send('\uFEFF' + csv);
});

// ============================================================================
// HEALTH + ERRORS
// ============================================================================
app.get('/healthz', (req, res) => {
  res.json({
    ok: true,
    gateway: payments.activeName,
    driver: require('./sqlite').driverName,
    time: new Date().toISOString(),
  });
});

app.use((req, res) => {
  res.status(404).render('error', { code: 404, message: 'We could not find that page.', title: 'Not found' });
});

app.use((err, req, res, next) => {
  if (err instanceof vault.IntegrityError) {
    console.error(`[INTEGRITY] ${err.message}`);
    return res.status(409).render('error', {
      code: 409, message: 'This record failed its integrity check. It was changed outside the application, so it has been rejected.', title: 'Record rejected',
    });
  }
  if (err.status && err.status < 500) {
    return res.status(err.status).render('error', { code: err.status, message: 'That request could not be read.', title: 'Bad request' });
  }
  console.error(err);
  res.status(500).render('error', { code: 500, message: 'Something went wrong on our side. Please try again.', title: 'Error' });
});

// ============================================================================
// BOOT
// ============================================================================
if (require.main === module) {
  accounts.ensureAdmin().then(() => app.listen(config.port, () => {
    const info = payments.describe();
    console.log(`\n  ${config.brand.name}`);
    console.log(`  ${'─'.repeat(52)}`);
    console.log(`  URL        ${config.baseUrl}  (port ${config.port})`);
    console.log(`  Database   ${require('./sqlite').driverName}`);
    console.log(`  Payments   ${info.label}${info.isSandbox ? '  (no credentials needed)' : ''}`);
    if (info.fellBack) {
      console.log(`\n  ! PAYMENT_GATEWAY=${info.requested} was requested but is not configured.`);
      console.log(`    ${info.fallbackReason}`);
      console.log(`    Falling back to the built-in sandbox gateway so booking still works.`);
    }
    console.log(`  Email      ${config.mail.host ? `SMTP ${config.mail.host}` : config.mail.outbox ? 'data/outbox/ (no SMTP configured)' : 'off (set SMTP_HOST, or MAIL_OUTBOX=true for local copies)'}`);
    console.log(`  Keys       ${keys.PURPOSES.map((p) => `${p} v${keys.activeVersion(p)}`).join(', ')}`);
    console.log('');
  }));
}

module.exports = app;
