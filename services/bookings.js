/** Bookings: capacity, lookups and changes, all through the encrypted vault. */
const db = require('../db');
const config = require('../config');
const helpers = require('../helpers');
const vault = require('./vault');

// A seat is held by any booking that is Pending or Paid. Pending bookings that
// are never paid for release automatically after SEAT_HOLD_MINUTES, so an
// abandoned checkout cannot block a seat forever.
const HOLDING = "('Pending','Paid')";
const now = () => new Date().toISOString();

const WORKSHOP_SELECT = `
  SELECT w.*,
         (SELECT COUNT(*) FROM bookings b
           WHERE b.workshop_id = w.id AND b.payment_status IN ${HOLDING}) AS seats_taken,
         (SELECT COUNT(*) FROM bookings b
           WHERE b.workshop_id = w.id AND b.payment_status = 'Paid') AS paid_count,
         (w.capacity - (SELECT COUNT(*) FROM bookings b
           WHERE b.workshop_id = w.id AND b.payment_status IN ${HOLDING})) AS seats_remaining
    FROM workshops w`;

/** Row by row, because each changed booking needs a new integrity tag. */
function releaseExpiredHolds() {
  const cutoff = new Date(Date.now() - config.seatHoldMinutes * 60000).toISOString();
  const expired = vault.all('bookings', "payment_status = 'Pending' AND created_at <= ?", cutoff);
  for (const booking of expired) {
    vault.update('bookings', booking.id, {
      payment_status: 'Expired',
      payment_note: booking.payment_note || 'Seat hold expired before payment was completed',
      updated_at: now(),
    });
  }
  return expired.length;
}

const seatsTaken = (workshopId) =>
  db.prepare(`SELECT COUNT(*) AS c FROM bookings WHERE workshop_id = ? AND payment_status IN ${HOLDING}`).get(workshopId).c;

function listActiveWorkshops() {
  releaseExpiredHolds();
  return db.prepare(`${WORKSHOP_SELECT} WHERE w.status = 'active' ORDER BY w.workshop_date`).all();
}

const listAllWorkshops = () => db.prepare(`${WORKSHOP_SELECT} ORDER BY w.workshop_date`).all();
const getWorkshop = (id) => db.prepare(`${WORKSHOP_SELECT} WHERE w.id = ?`).get(id);
const relatedWorkshops = (id) =>
  db.prepare(`${WORKSHOP_SELECT} WHERE w.status = 'active' AND w.id <> ? ORDER BY w.workshop_date LIMIT 3`).all(id);

const workshopTitles = () => new Map(db.prepare('SELECT id, title FROM workshops').all().map((w) => [w.id, w.title]));

/** Adds the workshop's public details to a decrypted booking. */
function withWorkshop(booking) {
  if (!booking) return null;
  const { id, status, price, created_at, ...workshop } = db.prepare('SELECT * FROM workshops WHERE id = ?').get(booking.workshop_id);
  return { ...workshop, ...booking, workshop_status: status };
}

const byId = (id) => withWorkshop(vault.byId('bookings', id));
const byTranId = (tranId) => (tranId ? withWorkshop(vault.get('bookings', 'tran_lookup = ?', vault.lookup(tranId))) : null);
const byPaymentId = (paymentId) => (paymentId ? withWorkshop(vault.get('bookings', 'payment_lookup = ?', vault.lookup(paymentId))) : null);
const forUser = (userId) => vault.all('bookings', 'user_id = ? ORDER BY created_at DESC, id DESC', userId).map(withWorkshop);
const holding = (workshopId) => vault.all('bookings', `workshop_id = ? AND payment_status IN ${HOLDING}`, workshopId).map(withWorkshop);
const activeFor = (userId, workshopId) =>
  vault.get('bookings', `user_id = ? AND workshop_id = ? AND payment_status IN ${HOLDING}`, userId, workshopId);

const update = (id, fields) => vault.update('bookings', id, { ...fields, updated_at: now() });

/**
 * Reserve a seat inside an IMMEDIATE transaction so two people racing for the
 * final seat cannot both win it. The capacity check and the INSERT have to be
 * atomic; checking first and inserting after would leave a gap between them.
 */
function reserveSeat(workshopId, userId, attendee, gateway) {
  return vault.transaction(() => {
    const workshop = db.prepare("SELECT * FROM workshops WHERE id = ? AND status = 'active'").get(workshopId);
    if (!workshop) return { ok: false, reason: 'That workshop is no longer available.' };
    const existing = activeFor(userId, workshopId); // a double click must not take two seats
    if (existing) return { ok: true, bookingId: existing.id, created: false };
    if (seatsTaken(workshopId) >= workshop.capacity) {
      return { ok: false, reason: 'Sorry — this workshop filled up while you were booking.' };
    }
    const bookingId = vault.insert('bookings', {
      user_id: userId, workshop_id: workshop.id, payment_status: 'Pending',
      attendee_name: attendee.name, attendee_email: attendee.email, attendee_phone: attendee.phone || '',
      attendee_company: attendee.company || '', attendee_notes: attendee.notes || '',
      amount: Number(workshop.price), currency: config.currency, gateway,
      tran_id: helpers.generateTranId(), public_token: helpers.generateToken(),
    });
    return { ok: true, bookingId, created: true };
  });
}

module.exports = {
  releaseExpiredHolds, workshopTitles, seatsTaken, listActiveWorkshops, listAllWorkshops, getWorkshop, relatedWorkshops,
  byId, byTranId, byPaymentId, forUser, holding, activeFor, update, reserveSeat,
};
