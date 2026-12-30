# Viva demonstration

About ten minutes. Have an authenticator app on your phone.

## Before you start

```bash
npm run reset-db     # copy the administrator password it prints
npm run seed
npm start
```

Log in once as `admin@workshops.com` and scan the QR code, so the admin is ready.

## 1. Registration and two-step login

1. Register a customer in a second browser. Scan the QR code and type the code.
2. Log out and log in again. After the password, open `/account` in the address
   bar: it sends you back. The password alone opens nothing.

**Code:** `routes/auth.js`, `crypto-core/totp.js`

## 2. What a database thief sees

1. In a second terminal run `npm run leak`.
2. Point at `sealed` in `users` (RSA) and `bookings` (ECC), `password_hash` with
   its salt, and `wrapped_secret` in `crypto_keys`.
3. Point out that a booking row shows no status, date, amount, customer or
   workshop. Workshop listings are ciphertext too.
4. Show the same customer in the browser at `/account`, decrypted.

**Code:** `services/vault.js`, functions `seal` and `open`

## 3. Posts and profile

1. As the customer, change the phone number at `/account`.
2. Send an enquiry, then edit it under **My enquiries**.
3. Book a workshop, pay with the sandbox, and post a review on the workshop page.
   Edit the review.
4. Under **My bookings**, choose **Edit** and change the attendee.

## 4. Tampering is caught

1. In the second terminal run `npm run tamper`. It swaps the encrypted contents
   of two bookings directly in the database, as an attacker could.
2. Open **Dashboard → Security**. Both bookings are listed as changed outside the
   application, and their own pages are refused.
3. Try to rotate the keys: the app refuses while a row is damaged.
4. Run `npm run tamper` again to swap them back. The check passes again.

**Code:** `services/vault.js`, function `tagInput`

## 5. Key rotation

1. On **Dashboard → Security**, choose **Rotate keys and re-encrypt all data**.
2. The versions move to v2 and v1 shows "Retired, erased". Bookings still open.
3. Open `/api/public-keys`: only public halves are published.

**Code:** `services/keys.js`, function `rotateKeys` in `services/vault.js`

## 6. Roles

1. As the customer, open `/admin/dashboard`: 403.
2. As the admin, suspend that customer under **Accounts**. Their next click logs
   them out.
3. Hide a review under **Reviews**. It disappears from the public page.

## 7. Tests

Run `npm test`. The first suite compares each algorithm with published answers.

## Questions to expect

**Why ElGamal and not ECIES?** ECIES uses the curve only to agree on a key, then
encrypts with a symmetric cipher such as AES. That is not allowed here. ElGamal
encrypts the data itself with curve arithmetic.

**Why split data into blocks?** RSA-2048 with OAEP carries 190 bytes at a time,
and one curve point carries 30. Longer text is cut into blocks, and each block
has its own randomness.

**HMAC uses a shared secret. Is that symmetric encryption?** No. It hides
nothing. It only proves that data has not changed, and the assignment asks for
it.

**Why does a changed row fail even when the ciphertext is untouched?** The tag
covers every column, the table name and the row id, so a changed status or a
ciphertext copied from another row also fails.

**How do you count free seats if everything is encrypted?** Each booking stores an
HMAC of its workshop number. The app selects by that value, decrypts the matches
and counts the held seats.

**How do you find a user when emails are encrypted?** RSA-OAEP gives a different
result each time, so it cannot be searched. The app stores an HMAC of the email
and searches for that.

**Where does the randomness come from?** The operating system supplies one seed
through `crypto.getRandomValues`. The generator in `crypto-core/random.js`
produces everything after that. It is the only built-in cryptographic call. It is
not an encryption function, and software cannot replace it safely.

**What if `keys/master.json` is lost?** The data is unreadable, by design. That
is why it needs a backup kept away from the database.

**What would you change for production?** Use an audited library and keep the
master key in a hardware or cloud key service.
