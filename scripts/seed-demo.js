/**
 * Loads a realistic demo dataset on top of the seed workshops: customers,
 * bookings in every payment state, reviews, and a few enquiries. Everything
 * goes through the vault, so it is encrypted exactly like real data.
 *
 * Usage: npm run seed
 */
const db = require('../db');
const config = require('../config');
const helpers = require('../helpers');
const vault = require('../services/vault');
const accounts = require('../services/accounts');

const PEOPLE = [
  ['Rafiq Ahmed', 'rafiq@northwind.test', '01711000001', 'Northwind Logistics'],
  ['Sadia Chowdhury', 'sadia@brightpath.test', '01711000002', 'BrightPath Consulting'],
  ['Imran Hossain', 'imran@deltabank.test', '01711000003', 'Delta Bank'],
  ['Nusrat Jahan', 'nusrat@orbitmedia.test', '01711000004', 'Orbit Media'],
  ['Tanvir Alam', 'tanvir@apexgroup.test', '01711000005', 'Apex Group'],
  ['Farhana Akter', 'farhana@lumentech.test', '01711000006', 'Lumen Tech'],
];

const STATUSES = ['Paid', 'Paid', 'Paid', 'Pending', 'Paid', 'Failed', 'Paid', 'Cancelled'];
const COMMENTS = [
  [5, 'Practical from the first hour. My team used the feedback model the next day.'],
  [4, 'Clear instructor and good exercises. I would have liked more time for questions.'],
  [5, 'Worth sending a whole team. The workbook alone is useful.'],
  [3, 'Good content, but the room was a little full.'],
];
const ENQUIRIES = [
  ['Kamrul Islam', 'Zenith Pharma', 'kamrul@zenith.test', '01811000001', 'Looking for a private session for 15 people in October.', 'New'],
  ['Ayesha Siddiqua', 'Meridian Ltd', 'ayesha@meridian.test', '01811000002', 'Do you offer this content in Bangla?', 'Contacted'],
  ['Shakib Rahman', 'Vertex Solutions', 'shakib@vertex.test', '01811000003', 'Interested in the full leadership track for our managers.', 'Converted'],
  ['Mehjabin Haque', 'Coastal Textiles', 'mehjabin@coastal.test', '01811000004', '', 'New'],
];

async function run() {
  console.log('\nSeeding demo data…\n');
  await accounts.ensureAdmin();

  const userIds = [];
  for (const [name, email, phone, company] of PEOPLE) {
    const existing = accounts.findByEmail(email);
    userIds.push(existing ? existing.id : await accounts.create({ name, email, phone, company, password: 'demo1234' }));
    if (!existing) console.log(`  user   ${email}  (password: demo1234)`);
  }

  const workshops = db.prepare("SELECT * FROM workshops WHERE status = 'active'").all();
  let bookingCount = 0;
  let reviewCount = 0;

  workshops.forEach((workshop, w) => {
    // Fill each workshop to a different degree so the seat meters vary.
    const target = Math.max(1, Math.floor(workshop.capacity * [0.9, 0.4, 0.25, 0.6, 1, 0.15][w % 6]));
    for (let i = 0; i < Math.min(target, PEOPLE.length); i++) {
      if (vault.get('bookings', 'user_id = ? AND workshop_id = ?', userIds[i], workshop.id)) continue;
      const [name, email, phone, company] = PEOPLE[i];
      const status = STATUSES[(w + i) % STATUSES.length];
      const paid = status === 'Paid';

      const bookingId = vault.insert('bookings', {
        user_id: userIds[i], workshop_id: workshop.id, payment_status: status, attempts: 1,
        paid_at: paid ? new Date().toISOString() : null,
        attendee_name: name, attendee_email: email, attendee_phone: phone, attendee_company: company, attendee_notes: '',
        amount: workshop.price, currency: config.currency, gateway: 'sandbox',
        tran_id: helpers.generateTranId(), public_token: helpers.generateToken(),
        card_type: paid ? ['Visa', 'bKash', 'Mastercard', 'Nagad'][i % 4] : null,
        bank_tran_id: paid ? `SEED-${helpers.generateToken(4).toUpperCase()}` : null,
      });
      vault.insert('payment_events', { booking_id: bookingId, event: 'booking.created', gateway: 'sandbox', detail: 'Seeded demo booking' });
      if (paid) vault.insert('payment_events', { booking_id: bookingId, event: 'payment.paid', gateway: 'sandbox', detail: 'Seeded demo payment' });
      bookingCount++;

      if (paid && i % 2 === 0) {
        const [rating, comment] = COMMENTS[(w + i / 2) % COMMENTS.length];
        vault.insert('reviews', { user_id: userIds[i], workshop_id: workshop.id, status: 'visible', rating, comment });
        reviewCount++;
      }
    }
  });
  console.log(`  ${bookingCount} bookings and ${reviewCount} reviews across ${workshops.length} workshops`);

  if (!vault.all('eoi_submissions').length) {
    ENQUIRIES.forEach(([name, company, email, phone, message, status], i) =>
      vault.insert('eoi_submissions', { workshop_id: workshops[i % workshops.length].id, name, company, email, phone, message, status })
    );
    console.log(`  ${ENQUIRIES.length} expressions of interest`);
  }
  console.log('\nDone. Each demo customer sets up two-step login at their first login.\n');
}

run().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
