# Corporate Workshops

A corporate training booking platform: expression-of-interest capture, a public
workshop catalogue with live seat counts, authenticated booking with hard
capacity limits, real payment-gateway integration with server-side verification,
and an admin dashboard for registrations, enquiries and workshop management.

Personal data is encrypted with RSA and elliptic-curve cryptography written from
scratch for this project, integrity-checked with HMAC, and protected by two-step
login. See **[Security](#security)**.

Built with Node.js, Express 5, EJS and SQLite. No build step, no bundler.

---

## Quick start

You need [Git](https://git-scm.com/downloads), [Node.js 24](https://nodejs.org)
and an authenticator app on your phone, such as Google Authenticator.

```bash
git clone -b cse447-security https://github.com/sobarslap/Workshop-Management.git
cd Workshop-Management
npm install
npm start
```

1. The first start prints the administrator password **once**, in the terminal.
   Copy it.
2. Open <http://localhost:3000>.
3. Log in as `admin@workshops.com` with that password, or register as a customer.
4. Scan the QR code with the authenticator app and type the 6-digit code.

No `.env` file, API key or database server is needed. Every copy creates its own
empty database and its own keys. Payments use the built-in test checkout, and
emails are off until you configure them in `.env` (see `.env.example`).

To add demo customers, bookings, reviews and enquiries, stop the server with
Ctrl+C, then:

```bash
npm run seed
npm start
```

> **Keep `keys/master.json`.** Without it that copy's database cannot be decrypted.
> Never commit it.

### If something goes wrong

| Problem | Fix |
|---|---|
| Lost the administrator password | `npm run reset-db` erases the data and prints a new one |
| Lost the phone or the authenticator entry | Stop the server, then `npm run reset-2fa -- admin@workshops.com` |
| Codes are refused | Turn on automatic time on both the phone and the computer |
| Port 3000 is in use | Copy `.env.example` to `.env` and change `PORT` and `BASE_URL` |
| `No SQLite driver available` | Install Node.js 24 |
| `npm install` stops with `EEXIST`, or `npm start` says `Cannot find module` | `npm ci --cache ./.npm-cache` reinstalls every package |

### Accounts

| Role | Email | Password |
|---|---|---|
| Administrator | `admin@workshops.com` | printed on first start, or set `ADMIN_PASSWORD` in `.env` before it |
| Customer | register your own, or `rafiq@northwind.test` after `npm run seed` | `demo1234` |

The first login of every account shows a QR code. Scan it with an authenticator
app, such as Google Authenticator, and type the 6-digit code.

### Scripts

| Command | What it does |
|---|---|
| `npm start` | Runs the server |
| `npm run dev` | Runs with auto-reload on file changes |
| `npm run seed` | Loads realistic demo data |
| `npm run reset-db` | Wipes and rebuilds the database; keeps the master key |
| `npm run reset-2fa -- <email>` | Lets an account set up two-step login again |
| `npm run rotate-master` | Replaces the master key (stop the server first) |
| `npm run leak` | Prints the raw database, as a thief would see it |
| `npm run tamper` | Swaps two bookings in the database to show that the app notices |
| `npm test` | Runs all three suites, no network needed |
| `npm run test:crypto` | Algorithms against published test vectors (31 checks) |
| `npm run test:gateways` | Gateway adapter tests (68 checks) |
| `npm run smoke` | End-to-end journeys and attacks (182 checks) |

---

## Booking platform features

| # | Requirement | Where it lives |
|---|---|---|
| 1 | EOI form (name, company, email, phone, workshop) | `GET/POST /eoi` → `views/eoi.ejs` |
| 2 | Automated acknowledgment after EOI | `services/mailer.js` → `eoiAcknowledgment()` |
| 3 | Listing with dates, seats remaining, price | `GET /workshops` → `views/workshops.ejs` |
| 4 | Mandatory login before booking | `requirePermission()` in `services/permissions.js` |
| 5 | Booking flow: date → attendee details → payment | `/workshops/:id` → `/book/:id` → `/booking/:id/pay` |
| 6 | Capacity limit, booking blocked when full | `reserveSeat()` in `services/bookings.js` |
| 7 | Payment status tracked per booking | `bookings.payment_status` + `payment_events` |
| 8 | Confirmation page + email | `/booking/:id/confirmation`, `bookingConfirmation()` |
| 9 | Admin dashboard with filters | `/admin/dashboard` |
| 10 | Admin workshop create / edit / cancel | `/admin/workshops/*` |
| 11 | Responsive, professional design | `public/css/style.css`, `docs/DESIGN.md` |

Beyond the brief: workshop reviews, password reset, login throttling, printable
receipts, CSV exports, a payment audit trail, refunds, an enquiry pipeline, and
seat-hold expiry.

---

## Security

### Course requirements (CSE447)

| Requirement | Where it lives |
|---|---|
| Login and registration | `routes/auth.js` |
| User information encrypted before storage, decrypted on use | `services/vault.js`, table `users` (RSA) |
| Passwords hashed and salted | `services/passwords.js`: PBKDF2-HMAC-SHA256, 600,000 rounds, 16-byte salt |
| Two-step authentication | `crypto-core/totp.js`, `services/accounts.js` |
| Key generation, distribution, storage, rotation | `services/keys.js`, `/admin/security` |
| Create, view and edit posts, all encrypted | Reviews and enquiries: `routes/account.js`; workshop listings: `server.js` (ECC) |
| Customers view and edit only their own bookings | `ownBooking` and `/booking/:id/edit` in `server.js` |
| View and update profile, encrypted | `/account` |
| All critical data, including keys, encrypted in the database | See [How data is stored](#how-data-is-stored) |
| MAC integrity check on stored data | HMAC-SHA256 tag on every row: `services/vault.js` |
| Only asymmetric encryption | RSA and EC-ElGamal; there is no symmetric cipher in the project |
| Two asymmetric algorithms for different parts | RSA: identities and key wrapping. ECC: workshops, bookings, payments, posts, sessions |
| Role-based access control | `services/permissions.js` |
| Secure sessions | `services/sessions.js` |
| Algorithms written from scratch | `crypto-core/`; a test fails if a crypto library is imported |

### How data is stored

| Data | Protection |
|---|---|
| Names, emails, phones, companies, authenticator secrets | RSA-2048 with OAEP padding |
| Workshops, bookings, payment details and status, enquiries, reviews, session details, failed logins, admin log | EC-ElGamal on curve P-256 |
| Passwords | PBKDF2, one way |
| Session and reset tokens | Only an HMAC of the token is stored |
| Secret halves of the working keys | RSA, under the master key in `keys/master.json` |
| Every row above | HMAC-SHA256 tag over all columns, the table name and the row id |

The tag is checked before anything is decrypted. If someone edits the database
directly, for example to swap one booking's contents with another's, the app refuses that row and
`/admin/security` lists it. To find an account by email, the app compares an
HMAC of the address, so the address itself is never stored in readable form.

Payment status, dates, amounts, and who booked which workshop are inside the
ciphertext too. To find or count rows, the app stores an HMAC of the customer
number and the workshop number, which means nothing without the secret key. Only
row ids and these HMACs are readable in the booking, review, enquiry, payment and
workshop tables. For accounts, the role, the active or suspended status and the
login bookkeeping stay readable, but the tag covers them.

### Keys

- **Generation**: on first start, from primes and points computed in `crypto-core/`.
- **Distribution**: code that encrypts receives only the public key. Public keys
  are published at `/api/public-keys`.
- **Storage**: secret halves are encrypted under the master key, which lives
  outside the database.
- **Rotation**: `/admin/security` creates new keys, re-encrypts every row in one
  transaction and erases the old secrets.

### Login and sessions

- A correct password alone opens nothing. The 6-digit code comes second, works
  once, and five wrong attempts lock the account for 15 minutes.
- The session cookie is HttpOnly, Secure and SameSite, is replaced at each login
  step, expires after 30 idle minutes or 8 hours, and stops working if it is
  copied to a different browser.
- Every form carries a CSRF token.
- Suspending an account, changing its role or resetting its password signs it
  out everywhere.
- The forgot-password page answers the same whether or not the address exists.

### Known limits

- `crypto-core/` is coursework. It passes published test vectors but has had no
  independent review, and JavaScript BigInt arithmetic is not constant-time. A
  production system should use an audited library.
- **One built-in cryptographic call remains:** `crypto.getRandomValues`, in
  `crypto-core/random.js`. It encrypts nothing. It fetches unpredictable bytes
  from the operating system to seed the random generator written here. A program
  cannot create unpredictability by itself, and a homemade seed would make every
  key guessable. All encryption, hashing, MAC and one-time-code algorithms are
  written from scratch.
- TLS (for example to the mail server or payment gateway, and in front of a
  deployed site) is handled by Node and the host, not by this code.
- The tag detects changed rows. It does not detect a deleted row, or a row
  replaced with its own older version. A damaged booking is left out of the seat
  count until it is repaired.
- Rows that share the same unreadable customer or workshop HMAC can be seen to
  belong together, though not to whom.
- Someone who holds both the database and the master key can read everything.
- Emails leave the app readable. `MAIL_OUTBOX=true` also saves them as readable
  files, so it is off by default.

---

## How the important parts work

### Capacity enforcement

A seat is held by any booking that is `Pending` or `Paid`. The check and the
insert happen inside a single `BEGIN IMMEDIATE` transaction, so two people
racing for the last seat cannot both win it:

```js
db.exec('BEGIN IMMEDIATE');
const taken = /* count of Pending + Paid */;
if (taken >= workshop.capacity) { db.exec('ROLLBACK'); return { ok: false }; }
/* INSERT the booking */
db.exec('COMMIT');
```

Checking first and inserting afterwards would leave a gap between the two where
a second request could slip through. The smoke test fires five simultaneous
bookings at a one-seat workshop and asserts exactly one wins.

Unpaid holds expire after `SEAT_HOLD_MINUTES` (default 30) and return to the
pool, so an abandoned checkout cannot block a seat forever.

### Payments

`services/payments.js` is a facade over three interchangeable gateways. Each
implements the same four methods, so switching providers is one line in `.env`
and changes nothing else in the application.

| Gateway | Credentials needed | Notes |
|---|---|---|
| `sandbox` | none | Built in. Serves its own hosted checkout page. **Default.** |
| `sslcommerz` | store ID + password | Real SSLCommerz v4 — sandbox store preconfigured |
| `bkash` | app key, secret, username, password | Real bKash Tokenized Checkout — sandbox creds preconfigured |

Both real sandboxes are already wired up in `.env.example`. To use one:

```bash
cp .env.example .env
# then set PAYMENT_GATEWAY=bkash   (or sslcommerz)
npm start
```

bKash sandbox test wallets, PINs and OTPs are listed in **[docs/PAYMENTS.md](docs/PAYMENTS.md)**
and are also shown on the payment page itself when bKash sandbox is active.

**The redirect from a gateway is never trusted.** When the customer comes back
to `/payment/success`, that POST body could be forged by anyone who knows the
URL. Nothing is marked `Paid` until a separate server-to-server call confirms
the status, transaction ID, amount and currency all match what we expect. If
that verification call itself fails, the booking stays `Pending` for an admin to
review rather than being optimistically marked paid.

The built-in sandbox gateway follows the same contract rather than shortcutting
it — it issues session keys, redirects to a checkout page on its own route, and
gets verified by `val_id` lookup. It can simulate a successful payment, a bank
decline, and a customer cancellation, so every branch is demonstrable offline.

The callback URLs given to a gateway carry an HMAC signature. A cancel, fail or
success callback without a valid signature or a verified payment changes nothing.

---

## Testing

```bash
npm test
```

The smoke suite boots the real server on a throwaway database and key file and
drives it over HTTP with a cookie jar. Besides every normal journey, it checks:

- a dump of every table contains none of the test names, emails or references
- a row edited, or swapped with another, in the database is rejected
- data stays readable after key rotation, and old secrets are gone
- a password without the code opens no page, and a used code is refused
- a copied cookie, a form without its token and an unsigned callback are refused
- five concurrent bookings on a one-seat workshop produce exactly one winner
- one customer cannot open or edit another customer's data

### Gateway adapters

```bash
npm run test:gateways
```

The SSLCommerz and bKash sandboxes need outbound internet, which is not always
available. This suite replaces `fetch` with a recording mock that replays the
exact response bodies both APIs return, then asserts the adapters send the right
fields to the right URLs and — more importantly — reject a tampered amount, a
mismatched transaction ID, a wrong invoice number and a non-completed status.

A live sandbox call proves the network works. It cannot easily prove we refuse a
forged callback, which is the thing actually worth testing.

```
Results  68 passed, 0 failed  (68 checks)
```

---

## Project layout

```
corporate-workshops/
├── server.js                   catalogue, booking, payment and admin routes
├── routes/                     login, account, reviews, admin security
├── crypto-core/                SHA, HMAC, PBKDF2, RSA, ECC, TOTP from scratch
├── config.js                   environment configuration
├── db.js                       schema
├── sqlite.js                   driver adapter (better-sqlite3 → node:sqlite)
├── helpers.js                  formatting and token helpers
├── services/
│   ├── keys.js                 key management
│   ├── vault.js                encrypted, integrity-checked storage
│   ├── accounts.js             users, two-step login, reset links, throttling
│   ├── passwords.js            password hashing in a worker thread
│   ├── permissions.js          roles
│   ├── sessions.js             sessions and CSRF
│   ├── bookings.js             workshops, capacity and booking queries
│   ├── first-workshops.js      catalogue of a new installation
│   ├── payments.js             gateway facade
│   ├── mailer.js               email templates
│   └── gateways/               sandbox, SSLCommerz, bKash
├── views/                      EJS templates
├── public/css/style.css        design system
├── public/js/app.js            progressive enhancement only
├── scripts/                    seed, reset, key tools, tests
└── docs/
    ├── DESIGN.md               generated design specification
    ├── AI-USAGE.md             AI usage declaration
    ├── TESTING.md              manual test checklist
    └── VIVA.md                 demonstration script
```

### Database driver

`sqlite.js` prefers `better-sqlite3` and falls back to `node:sqlite`, built into
Node 22.13+. That fallback matters on Windows, where `better-sqlite3` needs
Visual Studio build tools to compile. **Use Node 24; 22.13 is the minimum.**

---

## Deployment

The app needs a persistent filesystem for its SQLite database, so a static host
will not work. Render, Railway and Fly.io all suit it.

1. Set `BASE_URL` to the deployed URL — payment gateways redirect back to it.
2. Mount a persistent disk at `data/`, or the database resets on each deploy.
3. Mount a persistent disk at `keys/` too, or the data cannot be decrypted.
4. Start command: `npm start`.

### Going live with a real gateway

Put production credentials in `.env`, set `SSLCZ_IS_LIVE=true` or
`BKASH_IS_LIVE=true`, and the adapters swap to the production hosts
automatically. Nothing else changes. Full checklist in
**[docs/PAYMENTS.md](docs/PAYMENTS.md)**.
