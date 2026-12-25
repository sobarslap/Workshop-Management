/**
 * Demonstrates the integrity check: marks an unpaid booking as paid directly in
 * the database, the way an attacker with file access would. The server can stay
 * running.
 *
 * Usage: npm run tamper
 *        npm run tamper -- undo <booking id>
 */
const path = require('path');
const Database = require('../sqlite');

const db = new Database(path.join(__dirname, '..', 'data', process.env.DB_FILE || 'app.db'));
const setStatus = db.prepare('UPDATE bookings SET payment_status = ? WHERE id = ?');
const [action, id] = process.argv.slice(2);

if (action === 'undo') {
  const { changes } = setStatus.run('Pending', Number(id) || 0);
  console.log(changes ? `Booking #${id} is back to Pending, so its tag matches again.` : 'No booking has that id.');
} else {
  const booking = db.prepare("SELECT id FROM bookings WHERE payment_status = 'Pending' ORDER BY id LIMIT 1").get();
  if (!booking) {
    console.log('There is no unpaid booking to change. Run "npm run seed" or start a booking first.');
  } else {
    setStatus.run('Paid', booking.id);
    console.log(`Booking #${booking.id} now says Paid in the database.`);
    console.log(`Open /admin/security and /admin/bookings/${booking.id}, then run: npm run tamper -- undo ${booking.id}`);
  }
}
