/**
 * End-to-end smoke test.
 *
 * Boots the real server, drives it over real HTTP with a cookie jar, and walks
 * every journey the milestone asks for: EOI, registration, login, booking,
 * capacity enforcement, payment (success / decline / cancel), confirmation,
 * admin CRUD and the password-reset flow.
 *
 * Run with:  npm run smoke
 *
 * It also attacks the security features: forged callbacks, tampered rows,
 * missing form tokens, stolen cookies, reused codes and key rotation.
 *
 * It uses a throwaway database and master key, so your real data is untouched.
 */
process.env.DB_FILE = 'smoke.db';
process.env.PAYMENT_GATEWAY = 'sandbox';
process.env.SANDBOX_LATENCY_MS = '0';
process.env.PORT = process.env.SMOKE_PORT || '3999';
process.env.BASE_URL = `http://localhost:${process.env.PORT}`;
process.env.MAIL_OUTBOX = 'true';
process.env.SMTP_HOST = ''; // never send real email from a test
process.env.PBKDF2_ITERATIONS = '1000'; // fast tests; the real default is checked below
process.env.ADMIN_EMAIL = 'admin@workshops.com';
process.env.ADMIN_PASSWORD = 'smoke-admin-1';

const fs = require('fs');
const os = require('os');
const path = require('path');

const keyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cw-smoke-'));
process.env.MASTER_KEY_FILE = path.join(keyDir, 'master.json');

const dbFile = path.join(__dirname, '..', 'data', 'smoke.db');
['', '-wal', '-shm'].forEach((suffix) => {
  const file = dbFile + suffix;
  if (fs.existsSync(file)) fs.unlinkSync(file);
});

const app = require('../server');
const { totp } = require('../crypto-core');
const accounts = require('../services/accounts');
const keys = require('../services/keys');
const passwords = require('../services/passwords');
const payments = require('../services/payments');
const vault = require('../services/vault');
const BASE = process.env.BASE_URL;

let passed = 0;
let failed = 0;
const failures = [];

function check(label, condition, extra) {
  if (condition) {
    passed++;
    console.log(`  \x1b[32m✓\x1b[0m ${label}`);
  } else {
    failed++;
    failures.push(label + (extra ? ` — ${extra}` : ''));
    console.log(`  \x1b[31m✗\x1b[0m ${label}${extra ? ` \x1b[2m(${extra})\x1b[0m` : ''}`);
  }
}

function section(name) {
  console.log(`\n\x1b[1m${name}\x1b[0m`);
}

/** A tiny cookie-jar-backed fetch so sessions survive between requests. */
function makeClient() {
  const jar = new Map();
  let csrf = null;

  const client = async function client(pathname, options = {}) {
    const url = pathname.startsWith('http') ? pathname : BASE + pathname;
    const headers = { ...(options.headers || {}) };

    // A browser submits the token from the page it is on.
    if (options.method === 'POST' && options.csrf !== false) {
      if (!csrf) await client('/login');
      options = { ...options, body: { _csrf: csrf, ...(options.body || {}) } };
    }

    if (jar.size) {
      headers.cookie = [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
    }

    let body = options.body;
    if (body && typeof body === 'object' && !(body instanceof URLSearchParams)) {
      body = new URLSearchParams(body);
    }
    if (body) headers['content-type'] = 'application/x-www-form-urlencoded';

    const response = await fetch(url, {
      method: options.method || 'GET',
      headers,
      body,
      redirect: 'manual',
    });

    (response.headers.getSetCookie?.() || []).forEach((raw) => {
      const [pair] = raw.split(';');
      const index = pair.indexOf('=');
      const name = pair.slice(0, index).trim();
      const value = pair.slice(index + 1).trim();
      if (!value || raw.includes('Expires=Thu, 01 Jan 1970')) jar.delete(name);
      else jar.set(name, value);
    });

    const location = response.headers.get('location');

    // Follow redirects manually so each hop can be asserted on.
    if (options.follow !== false && location && response.status >= 300 && response.status < 400) {
      return client(location, { follow: options.follow, _depth: (options._depth || 0) + 1 });
    }

    const text = await response.text();
    csrf = text.match(/name="_csrf" value="([0-9a-f]+)"/)?.[1] || csrf;
    return { status: response.status, text, location, url, headers: response.headers };
  };
  client.jar = jar;
  return client;
}

/** The code an authenticator app would show, `ahead` time steps from now. */
const codeFor = (secret, ahead = 0) => totp.codeAt(totp.base32Decode(secret), totp.currentStep() + ahead);

/** Registers and completes two-step setup. Leaves client.secret for later logins. */
async function register(client, fields) {
  const setup = await client('/register', { method: 'POST', body: { password: 'goodpass1', confirm_password: 'goodpass1', ...fields } });
  client.secret = setup.text.match(/id="totp-secret"[^>]*>([A-Z2-7]+)</)?.[1];
  client.setupPage = setup;
  return client('/login/verify', { method: 'POST', body: { code: codeFor(client.secret) } });
}

/** Both login steps. Codes work once, so the replay marker is cleared to allow several logins in one test run. */
async function login(client, email, password, secret) {
  const first = await client('/login', { method: 'POST', body: { email, password } });
  if (!first.text.includes('Enter your code')) return first;
  vault.update('users', accounts.findByEmail(email).id, { totp_last_step: 0 });
  return client('/login/verify', { method: 'POST', body: { code: codeFor(secret) } });
}

const bookingBy = (email) => vault.all('bookings').find((b) => b.attendee_email === email);

async function run() {
  await accounts.ensureAdmin();
  const server = app.listen(process.env.PORT);
  await new Promise((resolve) => server.once('listening', resolve));

  const db = require('../db');
  const guest = makeClient();

  try {
    // ================= PUBLIC PAGES =================
    section('Public pages');
    for (const [label, route] of [
      ['Home page renders', '/'],
      ['Workshop listing renders', '/workshops'],
      ['EOI form renders', '/eoi'],
      ['Login page renders', '/login'],
      ['Register page renders', '/register'],
      ['Forgot-password page renders', '/forgot-password'],
    ]) {
      const res = await guest(route);
      check(label, res.status === 200, `status ${res.status}`);
    }

    const notFound = await guest('/this-does-not-exist');
    check('Unknown route returns 404', notFound.status === 404, `status ${notFound.status}`);

    const health = await guest('/healthz');
    check('Health endpoint responds', health.status === 200 && health.text.includes('sandbox'));

    // ================= FEATURE 1 + 2: EOI =================
    section('Feature 1 & 2 — Expression of interest + acknowledgment');
    const workshop = vault.all('workshops')[0];

    const eoiRes = await guest('/eoi', {
      method: 'POST',
      body: {
        name: 'Nadia Islam',
        company: 'Acme Ltd',
        email: 'nadia@acme.test',
        phone: '01711111111',
        workshop_id: workshop.id,
        message: 'Interested in a group of 6.',
      },
    });
    check('EOI submission accepted', eoiRes.status === 200, `status ${eoiRes.status}`);
    check('EOI success page shown', eoiRes.text.includes('Thanks, Nadia'));

    const eoiRow = vault.all('eoi_submissions').find((e) => e.email === 'nadia@acme.test');
    check('EOI stored in database', Boolean(eoiRow));
    check('EOI linked to the chosen workshop', eoiRow && eoiRow.workshop_id === workshop.id);
    check('EOI starts with status "New"', eoiRow && eoiRow.status === 'New');

    const outbox = path.join(__dirname, '..', 'data', 'outbox');
    const ackSent = fs.existsSync(outbox) && fs.readdirSync(outbox).some((f) => f.includes('received-your-interest'));
    check('Automated acknowledgment email generated', ackSent);

    const eoiInvalid = await guest('/eoi', { method: 'POST', body: { name: 'X', email: '', workshop_id: '' } });
    check('EOI rejects missing required fields', eoiInvalid.text.includes('required'));

    // ================= FEATURE 4: REGISTRATION / LOGIN =================
    section('Feature 4 — Mandatory registration & login');
    const user = makeClient();

    const blocked = await user(`/book/${workshop.id}`, { follow: false });
    check('Booking blocked while logged out', blocked.status === 302 && blocked.location === '/login',
      `→ ${blocked.location}`);

    const weakPassword = await user('/register', {
      method: 'POST',
      body: { name: 'Test User', email: 'buyer@acme.test', password: 'abc', confirm_password: 'abc' },
    });
    check('Weak password rejected', weakPassword.text.includes('at least 8 characters'));

    const mismatch = await user('/register', {
      method: 'POST',
      body: { name: 'Test User', email: 'buyer@acme.test', password: 'goodpass1', confirm_password: 'otherpass1' },
    });
    check('Mismatched passwords rejected', mismatch.text.includes('do not match'));

    const registered = await register(user, { name: 'Rafiq Ahmed', email: 'buyer@acme.test', phone: '01722222222', company: 'Acme Ltd' });
    check('Registration leads to authenticator setup, with a QR code', user.setupPage.text.includes('Set up two-step login') && user.setupPage.text.includes('<svg'));
    check('Logged in only after the first code', !user.setupPage.text.includes('Log out') && registered.text.includes('Log out') && registered.text.includes('Rafiq'));

    const duplicate = await makeClient()('/register', {
      method: 'POST',
      body: { name: 'Someone', email: 'buyer@acme.test', password: 'goodpass1', confirm_password: 'goodpass1' },
    });
    check('Duplicate email rejected', duplicate.text.includes('already exists'));

    const dbUser = db.prepare('SELECT * FROM users WHERE id = ?').get(accounts.findByEmail('buyer@acme.test').id);
    check('Password stored as a salted PBKDF2 hash', /^pbkdf2-sha256\$\d+\$[0-9a-f]{32}\$[0-9a-f]{64}$/.test(dbUser.password_hash));
    check('Password never stored in plain text', Boolean(dbUser) && !dbUser.password_hash.includes('goodpass1'));

    // ---- Login feature: throttle ----
    const attacker = makeClient();
    let lockMessage = '';
    for (let i = 0; i < 6; i++) {
      const res = await attacker('/login', {
        method: 'POST',
        body: { email: 'buyer@acme.test', password: 'wrong-password' },
      });
      lockMessage = res.text;
    }
    check('Account locks after repeated failed logins', lockMessage.includes('locked') || lockMessage.includes('Too many'));
    accounts.clearFailures('buyer@acme.test');

    // The right password hidden behind a burst of wrong ones, all sent before the first is checked.
    const burst = await Promise.all(Array.from({ length: 9 }, () => makeClient()).map(async (c) => {
      await c('/login');
      return c;
    }));
    const { verifyPassword } = passwords;
    passwords.verifyPassword = async (password, hash) => { // the right guess finishes last
      await new Promise((resolve) => setTimeout(resolve, password === 'goodpass1' ? 300 : 100));
      return verifyPassword(password, hash);
    };
    const answers = await Promise.all(burst.map((c, i) =>
      c('/login', { method: 'POST', body: { email: 'buyer@acme.test', password: i === 8 ? 'goodpass1' : 'wrong-password' } })));
    passwords.verifyPassword = verifyPassword;
    check('A burst of simultaneous guesses cannot slip past the lock', !answers.some((r) => r.text.includes('Enter your code')));
    accounts.clearFailures('buyer@acme.test');

    // ================= TWO-STEP LOGIN =================
    section('Two-step login');
    const halfway = makeClient();
    const afterPassword = await halfway('/login', { method: 'POST', body: { email: 'buyer@acme.test', password: 'goodpass1' } });
    check('Correct password asks for a code', afterPassword.text.includes('Enter your code'));
    for (const route of ['/account', '/my-bookings', `/book/${workshop.id}`, '/admin/dashboard']) {
      const res = await halfway(route, { follow: false });
      check(`Password alone does not open ${route}`, res.status === 302 && res.location === '/login', `status ${res.status}`);
    }
    const reused = await halfway('/login/verify', { method: 'POST', body: { code: codeFor(user.secret, 0) } });
    check('A code that was already used is refused', reused.text.includes('already used') || reused.text.includes('not correct'));
    const wrongCode = await halfway('/login/verify', { method: 'POST', body: { code: '000000' } });
    check('A wrong code is refused', wrongCode.text.includes('not correct'));
    const setupAgain = await halfway('/login/setup', { follow: false });
    check('The secret is never shown again after setup', setupAgain.status === 302 && setupAgain.location === '/login/verify');
    const goodLogin = await login(makeClient(), 'buyer@acme.test', 'goodpass1', user.secret);
    check('Password plus a fresh code logs in', goodLogin.text.includes('Welcome back'));

    const guesser = makeClient();
    await guesser('/login', { method: 'POST', body: { email: 'buyer@acme.test', password: 'goodpass1' } });
    let guess;
    for (let i = 0; i < 5; i++) guess = await guesser('/login/verify', { method: 'POST', body: { code: '000000' } });
    check('Guessing codes locks the account', guess.text.includes('Too many') || guess.text.includes('expired'));
    accounts.clearFailures('buyer@acme.test');

    // ================= FEATURE 5: BOOKING FLOW =================
    section('Feature 5 — Booking flow');
    const bookForm = await user(`/book/${workshop.id}`);
    check('Booking form reachable when logged in', bookForm.status === 200 && bookForm.text.includes("Who's attending"));

    const booked = await user(`/book/${workshop.id}`, {
      method: 'POST',
      body: {
        attendee_name: 'Rafiq Ahmed',
        attendee_email: 'rafiq@acme.test',
        attendee_phone: '01722222222',
        attendee_company: 'Acme Ltd',
        attendee_notes: 'Vegetarian lunch',
      },
    });
    check('Booking created and lands on payment page', booked.status === 200 && booked.text.includes('Complete your payment'));

    const booking = bookingBy('rafiq@acme.test');
    check('Booking row created', Boolean(booking));
    check('Booking starts as Pending', booking && booking.payment_status === 'Pending');
    check('Booking has a unique transaction reference', booking && booking.tran_id.startsWith('CW-'));
    check('Attendee details snapshotted onto booking', booking && booking.attendee_notes === 'Vegetarian lunch');
    check('Amount copied from the workshop price', booking && Number(booking.amount) === Number(workshop.price));

    const duplicateBooking = await user(`/book/${workshop.id}`, { follow: false });
    check('Duplicate booking redirects to existing one',
      duplicateBooking.status === 302 && duplicateBooking.location.includes(`/booking/${booking.id}/pay`),
      `→ ${duplicateBooking.location}`);

    // ================= PAYMENT: SUCCESS =================
    section('Payment — successful path');
    const checkout = await user(`/booking/${booking.id}/checkout`, { method: 'POST', follow: false });
    check('Checkout redirects to the gateway',
      checkout.status === 302 && checkout.location.includes('/sandbox-gateway/'),
      `→ ${checkout.location}`);

    const sessionKey = checkout.location.split('/sandbox-gateway/')[1];
    const gatewayPage = await user(`/sandbox-gateway/${sessionKey}`);
    check('Hosted checkout page renders', gatewayPage.status === 200 && gatewayPage.text.includes('Sandbox Gateway'));

    const sessionRow = vault.get('sandbox_sessions', 'session_lookup = ?', vault.lookup('session_key', sessionKey));
    check('Gateway session recorded', Boolean(sessionRow) && sessionRow.status === 'CREATED');
    check('Gateway session amount matches the booking',
      sessionRow && Number(sessionRow.amount) === Number(booking.amount));

    const paidResult = await user(`/sandbox-gateway/${sessionKey}`, {
      method: 'POST',
      body: { action: 'pay', method: 'bKash' },
    });
    check('Payment completes and shows confirmation', paidResult.text.includes('booked') && paidResult.text.includes(booking.tran_id));

    const paidBooking = vault.byId('bookings', booking.id);
    check('Booking marked Paid', paidBooking.payment_status === 'Paid');
    check('paid_at timestamp recorded', Boolean(paidBooking.paid_at));
    check('Bank transaction id stored', Boolean(paidBooking.bank_tran_id));
    check('Payment method stored', paidBooking.card_type === 'bKash');

    const events = payments.eventsFor(booking.id);
    check('Payment audit trail written', events.length >= 3, `${events.length} events`);
    check('Audit trail contains a paid event', events.some((e) => e.event === 'payment.paid'));
    check('Gateway response archived with the event', events.some((e) => e.event === 'payment.paid' && e.payload.includes('VALID')));

    const confirmEmail = fs.readdirSync(outbox).some((f) => f.includes('confirmed'));
    check('Confirmation email generated', confirmEmail);

    const receipt = await user(`/booking/${booking.id}/receipt`);
    check('Printable receipt renders', receipt.status === 200 && receipt.text.includes('Receipt'));

    // ---- Tamper resistance ----
    section('Payment — verification & tamper resistance');
    const forged = await makeClient()(
      `/payment/success?tran_id=${encodeURIComponent(paidBooking.tran_id)}&val_id=TOTALLY-MADE-UP`,
      { follow: false }
    );
    check('Forged callback does not reveal the private booking link', !forged.location.includes('t='), `→ ${forged.location}`);
    check('Forged callback on a paid booking does not corrupt it',
      vault.byId('bookings', booking.id).payment_status === 'Paid');

    // A brand-new booking hit with a forged success callback must NOT become paid.
    const victimClient = makeClient();
    await register(victimClient, { name: 'Victim User', email: 'victim@acme.test' });
    const otherWorkshop = vault.all('workshops').find((w) => w.id !== workshop.id);
    await victimClient(`/book/${otherWorkshop.id}`, {
      method: 'POST',
      body: { attendee_name: 'Victim User', attendee_email: 'victim@acme.test' },
    });
    const victimBooking = bookingBy('victim@acme.test');
    await makeClient()(
      `/payment/success?tran_id=${encodeURIComponent(victimBooking.tran_id)}&val_id=FORGED-VAL-ID`,
      { follow: false }
    );
    const afterForge = vault.byId('bookings', victimBooking.id);
    check('Forged success callback is rejected, not trusted',
      afterForge.payment_status !== 'Paid', `status became ${afterForge.payment_status}`);
    check('Forged success callback leaves the booking untouched', afterForge.payment_status === 'Pending');
    for (const outcome of ['cancel', 'fail']) {
      const res = await makeClient()(`/payment/${outcome}?tran_id=${victimBooking.tran_id}&sig=${'0'.repeat(64)}`, { follow: false });
      check(`A stranger cannot ${outcome} someone's payment`,
        res.status === 400 && vault.byId('bookings', victimBooking.id).payment_status === 'Pending');
    }

    // The browser redirect and the gateway's own notification often arrive together.
    const pairClient = makeClient();
    await register(pairClient, { name: 'Pair Tester', email: 'pair@acme.test' });
    const pairForm = { method: 'POST', body: { attendee_name: 'Pair Tester', attendee_email: 'pair@acme.test' } };
    await pairClient(`/book/${otherWorkshop.id}`, pairForm);
    await pairClient(`/book/${otherWorkshop.id}`, pairForm);
    check('Submitting the booking form twice holds one seat',
      vault.all('bookings').filter((b) => b.attendee_email === 'pair@acme.test').length === 1);
    const pair = bookingBy('pair@acme.test');
    const pairCheckout = await pairClient(`/booking/${pair.id}/checkout`, { method: 'POST', follow: false });
    const paidReturn = await pairClient(pairCheckout.location, { method: 'POST', body: { action: 'pay', method: 'Visa' }, follow: false });
    const { verify } = payments;
    payments.verify = async (args) => {
      const result = await verify(args);
      await new Promise((resolve) => setTimeout(resolve, 100)); // a real gateway takes time to answer
      return result;
    };
    await Promise.all([
      pairClient(paidReturn.location, { follow: false }),
      makeClient()(paidReturn.location.replace('/payment/success', '/payment/ipn'), { method: 'POST', csrf: false }),
    ]);
    payments.verify = verify;
    check('Redirect and notification together record one payment',
      payments.eventsFor(pair.id).filter((e) => e.event === 'payment.paid').length === 1 &&
        vault.byId('bookings', pair.id).payment_status === 'Paid');

    const newAttendee = { method: 'POST', body: { attendee_name: 'New Person', attendee_email: 'new.person@acme.test', attendee_notes: 'Halal' } };
    const editForm = await pairClient(`/booking/${pair.id}/edit`);
    check('The attendee form shows the current details', editForm.text.includes('Pair Tester'));
    const badEdit = await pairClient(`/booking/${pair.id}/edit`, { method: 'POST', body: { attendee_name: 'X', attendee_email: 'nonsense' } });
    check('An invalid attendee email is refused', badEdit.text.includes('valid attendee email') && bookingBy('pair@acme.test')?.id === pair.id);
    const attendeeSaved = await pairClient(`/booking/${pair.id}/edit`, newAttendee);
    const editedBooking = vault.byId('bookings', pair.id);
    check('A customer can change the attendee on their booking',
      attendeeSaved.text.includes('New Person') && editedBooking.attendee_notes === 'Halal' && editedBooking.payment_status === 'Paid');
    await victimClient(`/booking/${pair.id}/edit`, { method: 'POST', body: { attendee_name: 'Thief', attendee_email: 'thief@acme.test' } });
    check("Another customer cannot change it", vault.byId('bookings', pair.id).attendee_name === 'New Person');
    vault.update('bookings', pair.id, { payment_status: 'Refunded' });
    await pairClient(`/booking/${pair.id}/edit`, { method: 'POST', body: { attendee_name: 'Too Late', attendee_email: 'late@acme.test' } });
    check('A refunded booking can no longer be edited', vault.byId('bookings', pair.id).attendee_name === 'New Person');

    for (const outcome of ['success', 'cancel']) {
      await pairClient(paidReturn.location.replace('/payment/success', `/payment/${outcome}`), { follow: false });
      check(`Replaying an old ${outcome} link does not change a refund`, vault.byId('bookings', pair.id).payment_status === 'Refunded');
    }

    const pastId = vault.insert('workshops', { title: 'Past', workshop_date: '2020-01-01', capacity: 5, price: 100, status: 'active' });
    await pairClient(`/book/${pastId}`, pairForm);
    check('A workshop in the past cannot be booked', !vault.all('bookings').some((b) => b.workshop_id === pastId));
    db.prepare('DELETE FROM workshops WHERE id = ?').run(pastId);

    // ================= PAYMENT: DECLINE + CANCEL =================
    section('Payment — decline and cancel paths');
    const declineClient = makeClient();
    await register(declineClient, { name: 'Decline Tester', email: 'decline@acme.test' });
    await declineClient(`/book/${otherWorkshop.id}`, {
      method: 'POST',
      body: { attendee_name: 'Decline Tester', attendee_email: 'decline@acme.test' },
    });
    const declineBooking = bookingBy('decline@acme.test');
    const declineCheckout = await declineClient(`/booking/${declineBooking.id}/checkout`, { method: 'POST', follow: false });
    const declineKey = declineCheckout.location.split('/sandbox-gateway/')[1];
    const declined = await declineClient(`/sandbox-gateway/${declineKey}`, { method: 'POST', body: { action: 'fail' } });
    check('Declined payment shows a failure page', declined.text.includes('did not go through'));
    check('Declined booking marked Failed',
      vault.byId('bookings', declineBooking.id).payment_status === 'Failed');

    const retry = await declineClient(`/booking/${declineBooking.id}/checkout`, { method: 'POST', follow: false });
    check('Failed payment can be retried', retry.status === 302 && retry.location.includes('/sandbox-gateway/'));
    const retriedBooking = vault.byId('bookings', declineBooking.id);
    check('Retry issues a fresh transaction id', retriedBooking.tran_id !== declineBooking.tran_id);

    const cancelKey = retry.location.split('/sandbox-gateway/')[1];
    const cancelled = await declineClient(`/sandbox-gateway/${cancelKey}`, { method: 'POST', body: { action: 'cancel' } });
    check('Cancelled payment shows a cancellation page', cancelled.text.includes('cancelled'));
    check('Cancelled booking marked Cancelled',
      vault.byId('bookings', declineBooking.id).payment_status === 'Cancelled');

    // ================= FEATURE 6: CAPACITY =================
    section('Feature 6 — Capacity enforcement');
    const inDays = (days) => new Date(Date.now() + days * 86400000).toISOString().slice(0, 10);
    const statusCount = (workshopId, ...statuses) =>
      vault.all('bookings').filter((b) => b.workshop_id === workshopId && statuses.includes(b.payment_status)).length;
    const tinyId = vault.insert('workshops', { title: 'Capacity Test', workshop_date: inDays(40), capacity: 2, price: 100, status: 'active' });

    const seatTakers = [];
    for (let i = 1; i <= 3; i++) {
      const c = makeClient();
      await register(c, { name: `Seat Tester ${i}`, email: `seat${i}@acme.test` });
      seatTakers.push(c);
    }

    const first = await seatTakers[0](`/book/${tinyId}`, {
      method: 'POST',
      body: { attendee_name: 'Seat One', attendee_email: 'seat1@acme.test' },
    });
    check('First seat books successfully', first.text.includes('Complete your payment'));

    const second = await seatTakers[1](`/book/${tinyId}`, {
      method: 'POST',
      body: { attendee_name: 'Seat Two', attendee_email: 'seat2@acme.test' },
    });
    check('Second seat books successfully', second.text.includes('Complete your payment'));

    const third = await seatTakers[2](`/book/${tinyId}`, {
      method: 'POST',
      body: { attendee_name: 'Seat Three', attendee_email: 'seat3@acme.test' },
    });
    check('Third booking blocked once capacity is reached',
      third.text.includes('filled up') || third.text.includes('fully booked'));

    const heldSeats = statusCount(tinyId, 'Pending', 'Paid');
    check('Never oversold beyond capacity', heldSeats === 2, `${heldSeats} seats held on a 2-seat workshop`);

    const listing = await guest('/workshops');
    check('Full workshop shows as fully booked on the listing', listing.text.includes('Fully booked'));

    // Concurrency: five simultaneous attempts on one remaining seat.
    const raceId = vault.insert('workshops', { title: 'Race Test', workshop_date: inDays(41), capacity: 1, price: 100, status: 'active' });

    const racers = [];
    for (let i = 1; i <= 5; i++) {
      const c = makeClient();
      await register(c, { name: `Racer ${i}`, email: `race${i}@acme.test` });
      racers.push(c);
    }
    await Promise.all(
      racers.map((c, i) =>
        c(`/book/${raceId}`, {
          method: 'POST',
          body: { attendee_name: `Racer ${i + 1}`, attendee_email: `race${i + 1}@acme.test` },
        }).catch(() => null)
      )
    );
    const raceSeats = statusCount(raceId, 'Pending', 'Paid');
    check('Concurrent race for the last seat yields exactly one winner', raceSeats === 1, `${raceSeats} winners`);

    // ---- Seat hold expiry ----
    for (const b of vault.all('bookings').filter((row) => row.workshop_id === tinyId && row.payment_status === 'Pending')) {
      vault.update('bookings', b.id, { created_at: new Date(Date.now() - 120 * 60000).toISOString() });
    }
    await guest('/workshops');
    const afterExpiry = statusCount(tinyId, 'Expired');
    check('Stale unpaid holds expire and release their seats', afterExpiry > 0, `${afterExpiry} expired`);

    // ================= MY BOOKINGS =================
    section('Customer account');
    const myBookings = await user('/my-bookings');
    check('My-bookings page lists the booking', myBookings.status === 200 && myBookings.text.includes(workshop.title));

    const account = await user('/account');
    check('Account page renders', account.status === 200 && account.text.includes('Active sessions') && account.text.includes('This device'));

    const profileUpdate = await user('/account', {
      method: 'POST',
      body: { name: 'Rafiq A. Ahmed', phone: '01799999999', company: 'Acme Group' },
    });
    check('Profile update saves', profileUpdate.text.includes('Profile updated'));

    // Ownership: another user must not see this booking.
    const nosey = makeClient();
    await register(nosey, { name: 'Nosey Parker', email: 'nosey@acme.test' });
    const peek = await nosey(`/booking/${booking.id}/confirmation`, { follow: false });
    check("Other users cannot open someone else's booking",
      peek.status === 302 && peek.location.includes('my-bookings'), `→ ${peek.location}`);

    const tokenAccess = await makeClient()(`/booking/${booking.id}/confirmation?t=${paidBooking.public_token}`);
    check('Public token grants access after a gateway redirect', tokenAccess.status === 200 && tokenAccess.text.includes(paidBooking.tran_id));

    // ================= PASSWORD RESET =================
    section('Login feature — password reset');
    const resetClient = makeClient();
    const requested = await resetClient('/forgot-password', { method: 'POST', body: { email: 'buyer@acme.test' } });
    check('Reset request accepted', requested.text.includes('Check your inbox'));

    const unknownEmail = await makeClient()('/forgot-password', {
      method: 'POST',
      body: { email: 'nobody-here@nowhere.test' },
    });
    check('Unknown email gives an identical response (no account enumeration)',
      unknownEmail.text.includes('Check your inbox'));

    const resetRow = db.prepare('SELECT * FROM password_resets WHERE user_id = ?').get(dbUser.id);
    check('Reset token stored', Boolean(resetRow));
    check('Reset token stored hashed, not raw', Boolean(resetRow) && resetRow.token_hash.length === 64);

    // Pull the real token out of the generated email.
    const resetEmail = fs
      .readdirSync(outbox)
      .filter((f) => f.includes('reset'))
      .sort()
      .pop();
    const resetHtml = fs.readFileSync(path.join(outbox, resetEmail), 'utf8');
    const tokenMatch = resetHtml.match(/reset-password\/([a-f0-9]{64})/);
    check('Reset link present in the email', Boolean(tokenMatch));

    if (tokenMatch) {
      const token = tokenMatch[1];
      const resetPage = await makeClient()(`/reset-password/${token}`);
      check('Reset page opens with a valid token', resetPage.status === 200 && resetPage.text.includes('Set a new password'));

      const changed = await makeClient()(`/reset-password/${token}`, {
        method: 'POST',
        body: { password: 'brandnew99', confirm_password: 'brandnew99' },
      });
      check('Password successfully changed', changed.text.includes('has been changed'));

      const reuse = await makeClient()(`/reset-password/${token}`);
      check('Reset token cannot be reused', reuse.status === 400);

      check('Reset signs out every device', (await user('/account', { follow: false })).status === 302);
      const newLogin = await login(user, 'buyer@acme.test', 'brandnew99', user.secret);
      check('New password works, and still needs a code', newLogin.text.includes('Welcome back'));

      const oldLogin = await makeClient()('/login', {
        method: 'POST',
        body: { email: 'buyer@acme.test', password: 'goodpass1' },
      });
      check('Old password no longer works', oldLogin.text.includes('Invalid email or password'));
    }

    const badToken = await makeClient()('/reset-password/deadbeef');
    check('Invalid reset token rejected', badToken.status === 400);

    // ================= ADMIN =================
    section('Features 9 & 10 — Admin dashboard and workshop CRUD');
    const anon = await makeClient()('/admin/dashboard', { follow: false });
    check('Admin area blocked for logged-out visitors',
      anon.status === 302 && anon.location === '/login', `→ ${anon.location}`);

    const nonAdmin = await user('/admin/dashboard');
    check('Admin area blocked for normal users', nonAdmin.status === 403, `status ${nonAdmin.status}`);

    const admin = makeClient();
    const adminSetup = await admin('/login', { method: 'POST', body: { email: 'admin@workshops.com', password: 'smoke-admin-1' } });
    check('Administrator must set up two-step login too', adminSetup.text.includes('Set up two-step login'));
    admin.secret = adminSetup.text.match(/id="totp-secret"[^>]*>([A-Z2-7]+)</)[1];
    const adminLogin = await admin('/login/verify', { method: 'POST', body: { code: codeFor(admin.secret) } });
    check('Admin can log in', adminLogin.text.includes('Dashboard'));

    const dash = await admin('/admin/dashboard');
    check('Dashboard shows registrations', dash.status === 200 && dash.text.includes('Rafiq'));
    check('Dashboard shows revenue', dash.text.includes('Revenue collected'));

    const filtered = await admin(`/admin/dashboard?tab=bookings&status=Paid`);
    check('Filter by payment status works', filtered.status === 200 && filtered.text.includes('Paid'));

    const byWorkshop = await admin(`/admin/dashboard?tab=bookings&workshop_id=${workshop.id}`);
    check('Filter by workshop works', byWorkshop.status === 200);

    const byDate = await admin(`/admin/dashboard?tab=bookings&date=${workshop.workshop_date}`);
    check('Filter by date works', byDate.status === 200);

    const search = await admin('/admin/dashboard?tab=bookings&q=Rafiq');
    check('Search finds an attendee', search.text.includes('Rafiq'));

    const csv = await admin('/admin/bookings.csv');
    check('Registrations CSV exports', csv.status === 200 && csv.text.includes('Booking ID'));

    const eoiTab = await admin('/admin/dashboard?tab=eoi');
    check('Enquiries tab lists the EOI', eoiTab.text.includes('nadia@acme.test'));

    const eoiStatus = await admin(`/admin/eoi/${eoiRow.id}/status`, { method: 'POST', body: { status: 'Contacted' } });
    check('EOI status can be updated',
      vault.byId('eoi_submissions', eoiRow.id).status === 'Contacted');

    const eoiCsv = await admin('/admin/eoi.csv');
    check('Enquiries CSV exports', eoiCsv.status === 200 && eoiCsv.text.includes('Name'));

    const detail = await admin(`/admin/bookings/${booking.id}`);
    check('Booking detail page renders', detail.status === 200 && detail.text.includes('Audit trail'));

    // ---- Workshop CRUD ----
    const newForm = await admin('/admin/workshops/new');
    check('New-workshop form renders', newForm.status === 200);

    const created = await admin('/admin/workshops/new', {
      method: 'POST',
      body: {
        title: 'Smoke Test Workshop',
        description: 'Created by the automated smoke test.',
        workshop_date: '2027-03-15',
        capacity: '12',
        price: '5500',
        location: 'Dhaka',
        instructor: 'Test Instructor',
        start_time: '09:00',
        end_time: '17:00',
        level: 'Beginner',
      },
    });
    check('Workshop created', created.text.includes('has been published'));

    const createdRow = vault.all('workshops').find((w) => w.title === 'Smoke Test Workshop');
    check('New workshop stored with all fields',
      Boolean(createdRow) && createdRow.capacity === 12 && createdRow.instructor === 'Test Instructor');

    const invalidWorkshop = await admin('/admin/workshops/new', {
      method: 'POST',
      body: { title: '', workshop_date: '2027-01-01', capacity: '5', price: '100' },
    });
    check('Workshop validation rejects a missing title', invalidWorkshop.text.includes('title is required'));

    const badTimes = await admin('/admin/workshops/new', {
      method: 'POST',
      body: { title: 'Bad Times', workshop_date: '2027-01-01', capacity: '5', price: '100', start_time: '17:00', end_time: '09:00' },
    });
    check('Workshop validation rejects end time before start time', badTimes.text.includes('end time must be after'));

    const edited = await admin(`/admin/workshops/${createdRow.id}/edit`, {
      method: 'POST',
      body: {
        title: 'Smoke Test Workshop (Edited)',
        description: 'Updated.',
        workshop_date: '2027-03-16',
        capacity: '15',
        price: '6000',
        location: 'Dhaka',
        instructor: 'Test Instructor',
        level: 'Intermediate',
      },
    });
    check('Workshop edited', edited.text.includes('updated'));
    const editedRow = vault.byId('workshops', createdRow.id);
    check('Edits persisted', editedRow.title.includes('Edited') && editedRow.capacity === 15);

    const shrink = await admin(`/admin/workshops/${tinyId}/edit`, {
      method: 'POST',
      body: { title: 'Capacity Test', workshop_date: '2027-04-01', capacity: '0', price: '100' },
    });
    check('Capacity cannot be set below 1', shrink.text.includes('at least 1'));

    const roster = await admin(`/admin/workshops/${workshop.id}/attendees.csv`);
    check('Attendee roster CSV exports', roster.status === 200 && roster.text.includes('Attendee'));

    const cancelledWorkshop = await admin(`/admin/workshops/${createdRow.id}/cancel`, { method: 'POST' });
    check('Workshop cancelled', cancelledWorkshop.text.includes('cancelled'));
    check('Cancelled workshop status updated',
      vault.byId('workshops', createdRow.id).status === 'cancelled');

    const publicList = await guest('/workshops');
    check('Cancelled workshop hidden from the public listing', !publicList.text.includes('Smoke Test Workshop'));

    await admin(`/admin/workshops/${createdRow.id}/reactivate`, { method: 'POST' });
    check('Workshop re-activated',
      vault.byId('workshops', createdRow.id).status === 'active');

    // ---- Admin status override + refund ----
    const override = await admin(`/admin/bookings/${booking.id}/status`, { method: 'POST', body: { payment_status: 'Pending' } });
    check('Admin can override a payment status',
      vault.byId('bookings', booking.id).payment_status === 'Pending');
    await admin(`/admin/bookings/${booking.id}/status`, { method: 'POST', body: { payment_status: 'Paid' } });

    const refunded = await admin(`/admin/bookings/${booking.id}/refund`, { method: 'POST' });
    check('Admin can refund a paid booking',
      vault.byId('bookings', booking.id).payment_status === 'Refunded');

    const badStatus = await admin(`/admin/bookings/${booking.id}/status`, { method: 'POST', body: { payment_status: 'Nonsense' } });
    check('Invalid status value rejected', badStatus.text.includes('not a valid payment status'));

    // ================= REVIEWS + ENQUIRIES =================
    section('Reviews and enquiries');
    await admin(`/admin/bookings/${booking.id}/status`, { method: 'POST', body: { payment_status: 'Paid' } });
    const posted = await user(`/workshops/${workshop.id}/review`, { method: 'POST', body: { rating: '4', comment: 'Zebra-striped slides <script>alert(1)</script>' } });
    check('A paying customer can post a review', posted.text.includes('has been posted') && posted.text.includes('Zebra-striped'));
    check('Review text is escaped', !posted.text.includes('<script>alert(1)'));
    const editedReview = await user(`/workshops/${workshop.id}/review`, { method: 'POST', body: { rating: '5', comment: 'Edited giraffe text' } });
    check('The review can be edited', editedReview.text.includes('Edited giraffe text') && !editedReview.text.includes('Zebra-striped'));
    const noBooking = await nosey(`/workshops/${workshop.id}/review`, { method: 'POST', body: { rating: '1', comment: 'Never went' } });
    check('Someone without a paid booking cannot review', noBooking.text.includes('Only customers with a paid booking'));
    const review = vault.all('reviews')[0];
    await admin(`/admin/reviews/${review.id}/toggle`, { method: 'POST' });
    check('Admin can hide a review', !(await guest(`/workshops/${workshop.id}`)).text.includes('giraffe'));
    check('Customer cannot moderate reviews', (await user(`/admin/reviews/${review.id}/toggle`, { method: 'POST' })).status === 403);

    await user('/eoi', { method: 'POST', body: { name: 'Rafiq', email: 'buyer@acme.test', workshop_id: workshop.id, message: 'First wording' } });
    const enquiry = vault.all('eoi_submissions').find((e) => e.user_id === dbUser.id);
    const editEnquiry = await user(`/my-enquiries/${enquiry.id}/edit`, { method: 'POST', body: { workshop_id: workshop.id, message: 'Second wording' } });
    check('Customer can edit their enquiry', editEnquiry.text.includes('Second wording') && !editEnquiry.text.includes('First wording'));
    await nosey(`/my-enquiries/${enquiry.id}/edit`, { method: 'POST', body: { workshop_id: workshop.id, message: 'Hijacked' } });
    check("Another customer cannot edit it", vault.byId('eoi_submissions', enquiry.id).message === 'Second wording');

    // ================= ACCOUNTS =================
    section('Account management');
    const noseyId = accounts.findByEmail('nosey@acme.test').id;
    check('Accounts page lists people', (await admin('/admin/users')).text.includes('nosey@acme.test'));
    check('Customer cannot change roles', (await nosey(`/admin/users/${noseyId}/role`, { method: 'POST' })).status === 403);
    await admin(`/admin/users/${noseyId}/status`, { method: 'POST' });
    check('Suspension signs the person out at once', (await nosey('/account', { follow: false })).status === 302);
    const suspended = await nosey('/login', { method: 'POST', body: { email: 'nosey@acme.test', password: 'goodpass1' } });
    check('A suspended account cannot log in', suspended.text.includes('suspended'));
    const ownId = accounts.findByEmail('admin@workshops.com').id;
    check('Admin cannot suspend themselves', (await admin(`/admin/users/${ownId}/status`, { method: 'POST' })).text.includes('cannot change your own'));

    // ================= SESSIONS =================
    section('Sessions and forms');
    const noToken = await user('/account', { method: 'POST', csrf: false, body: { name: 'Forged' } });
    check('A form without its token is refused', noToken.status === 403);
    const cookieCheck = await makeClient()('/login');
    const setCookie = cookieCheck.headers.get('set-cookie') || '';
    check('Cookie is HttpOnly, Secure and SameSite', /HttpOnly/i.test(setCookie) && /Secure/i.test(setCookie) && /SameSite=Lax/i.test(setCookie));
    const cookie = user.jar.get('cw_session');
    check('The raw token is not in the database', !db.prepare('SELECT * FROM sessions').all().some((r) => JSON.stringify(r).includes(cookie.split('.')[0])));
    const altered = makeClient();
    altered.jar.set('cw_session', `${cookie.split('.')[0]}.${'0'.repeat(64)}`);
    check('A cookie with a wrong signature is refused', (await altered('/account', { follow: false })).status === 302);
    const thief = makeClient();
    thief.jar.set('cw_session', cookie);
    const stolen = await thief('/account', { follow: false, headers: { 'user-agent': 'Another browser' } });
    check('A copied cookie fails in another browser', stolen.status === 302);
    check('...and the session is revoked', (await user('/account', { follow: false })).status === 302);
    await login(user, 'buyer@acme.test', 'brandnew99', user.secret);

    const idle = vault.all('sessions', "user_id = ? AND kind = 'full'", dbUser.id);
    idle.forEach((row) => vault.update('sessions', row.id, { last_seen_at: new Date(Date.now() - 3600000).toISOString() }));
    check('An idle session expires', (await user('/account', { follow: false })).status === 302);
    await login(user, 'buyer@acme.test', 'brandnew99', user.secret);

    // ================= ENCRYPTION =================
    section('Encrypted storage');
    const PRIVATE = ['Rafiq', 'Nadia', 'acme.test', '01722222222', 'Acme', 'Vegetarian', 'giraffe', 'Second wording', booking.tran_id, 'bKash', user.secret, admin.secret,
      'Paid', 'Pending', 'Refunded', 'payment.paid', 'Leadership', 'Gulshan'];
    const dump = () => db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all()
      .map(({ name }) => JSON.stringify(db.prepare(`SELECT * FROM ${name}`).all())).join('\n');
    const found = PRIVATE.filter((text) => dump().includes(text));
    check('A full dump of every table shows no private text', found.length === 0, found.join(', '));
    const READABLE = { bookings: ['id', 'user_lookup', 'workshop_lookup', 'tran_lookup', 'payment_lookup'], reviews: ['id', 'user_lookup', 'workshop_lookup'],
      payment_events: ['id', 'booking_lookup'], workshops: ['id'], eoi_submissions: ['id', 'user_lookup'] };
    for (const [table, allowed] of Object.entries(READABLE)) {
      const extra = Object.keys(db.prepare(`SELECT * FROM ${table} LIMIT 1`).get()).filter((c) => ![...allowed, 'sealed', 'enc_version', 'mac_version', 'tag'].includes(c));
      check(`${table}: no status, date or account number is readable`, !extra.length, extra.join(', '));
    }
    check('A lookup value does not match across field types', vault.lookup('user_id', 2) !== vault.lookup('workshop_id', 2));
    db.pragma('wal_checkpoint(TRUNCATE)');
    const files = ['', '-wal'].map((suffix) => (fs.existsSync(dbFile + suffix) ? fs.readFileSync(dbFile + suffix, 'latin1') : '')).join('');
    const inFile = PRIVATE.filter((text) => files.includes(text));
    check('The raw database file shows no private text', inFile.length === 0, inFile.join(', '));

    // ================= TAMPERING =================
    section('Integrity');
    const clean = await admin('/admin/security');
    check('All records pass the integrity check', clean.text.includes('passed the integrity check'));
    const original = db.prepare('SELECT * FROM bookings WHERE id = ?').get(victimBooking.id);
    const restore = () => db.prepare('UPDATE bookings SET user_lookup = ?, sealed = ? WHERE id = ?').run(original.user_lookup, original.sealed, original.id);
    db.prepare('UPDATE bookings SET user_lookup = (SELECT user_lookup FROM bookings WHERE id = ?) WHERE id = ?').run(booking.id, original.id);
    const tampered = await admin(`/admin/bookings/${original.id}`);
    check('A booking moved to another customer in the database is rejected', tampered.status === 409);
    check('The security page names the damaged row', (await admin('/admin/security')).text.includes(`bookings #${original.id}`));
    const blockedRotation = await admin('/admin/security/rotate', { method: 'POST' });
    check('Rotation refuses to re-sign a damaged row', blockedRotation.text.includes('Rotation stopped'));
    restore();
    db.prepare('UPDATE bookings SET sealed = (SELECT sealed FROM bookings WHERE id = ?) WHERE id = ?').run(booking.id, original.id);
    check('Ciphertext copied from another row is rejected', (await admin(`/admin/bookings/${original.id}`)).status === 409);
    restore();
    db.prepare("UPDATE users SET role = 'admin' WHERE id = ?").run(dbUser.id);
    check('A role changed in the database gives no access', (await user('/admin/dashboard')).status === 409);
    db.prepare("UPDATE users SET role = 'user' WHERE id = ?").run(dbUser.id);
    const prices = db.prepare('SELECT id, sealed FROM workshops ORDER BY id LIMIT 2').all();
    const swapListing = db.prepare('UPDATE workshops SET sealed = ? WHERE id = ?');
    swapListing.run(prices[1].sealed, prices[0].id);
    check('A workshop changed in the database is rejected', (await guest(`/workshops/${prices[0].id}`)).status === 409);
    check('...and leaves the catalogue working', (await guest('/workshops')).status === 200 && (await user('/my-bookings')).status === 200);
    swapListing.run(prices[0].sealed, prices[0].id);
    check('Restored rows verify again', (await admin(`/admin/bookings/${original.id}`)).status === 200);

    // ================= ROTATION =================
    section('Key rotation');
    const before = db.prepare('SELECT sealed, email_lookup FROM users WHERE id = ?').get(dbUser.id);
    const rotated = await admin('/admin/security/rotate', { method: 'POST' });
    check('Admin can rotate the keys', rotated.text.includes('rows were re-encrypted'));
    const after = db.prepare('SELECT sealed, email_lookup, enc_version FROM users WHERE id = ?').get(dbUser.id);
    check('Data is re-encrypted under version 2', after.enc_version === 2 && after.sealed !== before.sealed && after.email_lookup !== before.email_lookup);
    check('Old secrets are erased', db.prepare("SELECT COUNT(*) AS c FROM crypto_keys WHERE status = 'retired' AND wrapped_secret IS NOT NULL").get().c === 0);
    check('Bookings still read correctly', (await user(`/booking/${booking.id}/confirmation`)).text.includes(booking.tran_id));
    check('Login still works', (await login(makeClient(), 'buyer@acme.test', 'brandnew99', user.secret)).text.includes('Welcome back'));
    const oldMaster = fs.readFileSync(process.env.MASTER_KEY_FILE, 'utf8');
    keys.rotateMaster();
    check('Master key can be replaced', fs.readFileSync(process.env.MASTER_KEY_FILE, 'utf8') !== oldMaster && vault.scan().every((t) => !t.damaged.length));
    const published = await guest('/api/public-keys');
    check('Public keys are published without secrets', published.text.includes('RSA-2048') && !/wrapped|secret/.test(published.text));

    // ================= LOGOUT =================
    section('Session');
    const loggedOut = await user('/logout', { method: 'POST' });
    check('Logout returns to home', loggedOut.status === 200);
    const afterLogout = await user('/my-bookings', { follow: false });
    check('Protected page blocked after logout',
      afterLogout.status === 302 && afterLogout.location === '/login', `→ ${afterLogout.location}`);
    await admin('/admin/security/rotate-session', { method: 'POST' });
    check('Rotating the session key signs everyone out', (await admin('/admin/dashboard', { follow: false })).status === 302);
    delete process.env.PBKDF2_ITERATIONS;
    delete require.cache[require.resolve('../config')];
    check('Real password hashing uses at least 600,000 rounds', require('../config').auth.pbkdf2Iterations >= 600000);
  } catch (err) {
    failed++;
    failures.push(`Uncaught error: ${err.stack}`);
    console.error('\n\x1b[31mUNCAUGHT ERROR\x1b[0m\n', err);
  } finally {
    server.close();
    fs.rmSync(keyDir, { recursive: true, force: true });
  }

  // ================= SUMMARY =================
  console.log(`\n${'─'.repeat(56)}`);
  console.log(`\x1b[1mResults\x1b[0m  ${passed} passed, ${failed} failed  (${passed + failed} checks)`);
  if (failures.length) {
    console.log('\n\x1b[31mFailures:\x1b[0m');
    failures.forEach((f) => console.log(`  · ${f}`));
  } else {
    console.log('\n\x1b[32mAll checks passed.\x1b[0m');
  }
  console.log('');

  process.exit(failed ? 1 : 0);
}

run();
