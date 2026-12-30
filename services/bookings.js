/** Bookings: capacity, lookups and changes, all through the encrypted vault. */
const db = require('../db');
const config = require('../config');
const helpers = require('../helpers');
const vault = require('./vault');

// A seat is held by any booking that is Pending or Paid. Pending bookings that
// are never paid for release automatically after SEAT_HOLD_MINUTES, so an
// abandoned checkout cannot block a seat forever.
const holdsSeat = (b) => b.payment_status === 'Pending' || b.payment_status === 'Paid';
const now = () => new Date().toISOString();

// The database cannot see a status, workshop or date, so rows are narrowed by
// lookup and the rest is filtered here, after decryption.
const forWorkshop = (id) => vault.all('bookings', 'workshop_lookup = ?', vault.lookup('workshop_id', id));

if (!db.prepare('SELECT 1 FROM workshops').get()) {
  require('./first-workshops').forEach((w) => vault.insert('workshops', { ...w, status: 'active' }));
}

function releaseExpiredHolds() {
  const cutoff = new Date(Date.now() - config.seatHoldMinutes * 60000).toISOString();
  const expired = vault.all('bookings').filter((b) => b.payment_status === 'Pending' && b.created_at <= cutoff);
  for (const booking of expired) {
    vault.update('bookings', booking.id, {
      payment_status: 'Expired',
      payment_note: booking.payment_note || 'Seat hold expired before payment was completed',
      updated_at: now(),
    });
  }
  return expired.length;
}

const seatsTaken = (workshopId) => forWorkshop(workshopId).filter(holdsSeat).length;

function withSeats(workshop) {
  const booked = forWorkshop(workshop.id);
  const taken = booked.filter(holdsSeat).length;
  return {
    ...workshop,
    seats_taken: taken,
    paid_count: booked.filter((b) => b.payment_status === 'Paid').length,
    seats_remaining: workshop.capacity - taken,
  };
}

const listAllWorkshops = () =>
  vault.all('workshops').map(withSeats).sort((a, b) => a.workshop_date.localeCompare(b.workshop_date));

function listActiveWorkshops() {
  releaseExpiredHolds();
  return listAllWorkshops().filter((w) => w.status === 'active');
}

function getWorkshop(id) {
  const workshop = vault.byId('workshops', id);
  return workshop && withSeats(workshop);
}

const relatedWorkshops = (id) => listAllWorkshops().filter((w) => w.status === 'active' && w.id !== id).slice(0, 3);
const workshopTitles = () => new Map(vault.all('workshops').map((w) => [w.id, w.title]));

/** Adds the workshop's details to a booking. A damaged workshop must not hide the bookings made for it. */
function withWorkshop(booking) {
  if (!booking) return null;
  const found = vault.all('workshops', 'id = ?', booking.workshop_id)[0] || { title: 'Workshop unavailable', workshop_date: '', status: 'cancelled' };
  const { id, status, price, created_at, ...workshop } = found;
  return { ...workshop, ...booking, workshop_status: status };
}

const byId = (id) => withWorkshop(vault.byId('bookings', id));
const byTranId = (tranId) => (tranId ? withWorkshop(vault.get('bookings', 'tran_lookup = ?', vault.lookup('tran_id', tranId))) : null);
const byPaymentId = (paymentId) => (paymentId ? withWorkshop(vault.get('bookings', 'payment_lookup = ?', vault.lookup('payment_id', paymentId))) : null);
const all = () => vault.all('bookings', '1 = 1 ORDER BY id DESC').map(withWorkshop);
const forUser = (userId) => vault.all('bookings', 'user_lookup = ? ORDER BY id DESC', vault.lookup('user_id', userId)).map(withWorkshop);
const holding = (workshopId) => forWorkshop(workshopId).filter(holdsSeat).map(withWorkshop);
const activeFor = (userId, workshopId) => forWorkshop(workshopId).find((b) => b.user_id === userId && holdsSeat(b));
/** Only someone who paid for a seat may review the workshop. */
const hasPaid = (userId, workshopId) => forWorkshop(workshopId).some((b) => b.user_id === userId && b.payment_status === 'Paid');

const update = (id, fields) => vault.update('bookings', id, { ...fields, updated_at: now() });

/**
 * Reserve a seat inside an IMMEDIATE transaction so two people racing for the
 * final seat cannot both win it. The capacity check and the INSERT have to be
 * atomic; checking first and inserting after would leave a gap between them.
 */
function reserveSeat(workshopId, userId, attendee, gateway) {
  return vault.transaction(() => {
    const workshop = vault.byId('workshops', workshopId);
    if (workshop?.status !== 'active') return { ok: false, reason: 'That workshop is no longer available.' };
    const existing = activeFor(userId, workshopId); // a double click must not take two seats
    if (existing) return { ok: true, bookingId: existing.id, created: false };
    if (seatsTaken(workshopId) >= workshop.capacity) {
      return { ok: false, reason: 'Sorry — this workshop filled up while you were booking.' };
    }
    const bookingId = vault.insert('bookings', {
      user_id: userId, workshop_id: workshop.id, payment_status: 'Pending', attempts: 0,
      ...attendee,
      amount: Number(workshop.price), currency: config.currency, gateway,
      tran_id: helpers.generateTranId(), public_token: helpers.generateToken(),
    });
    return { ok: true, bookingId, created: true };
  });
}

module.exports = {
  releaseExpiredHolds, workshopTitles, seatsTaken, listActiveWorkshops, listAllWorkshops, getWorkshop, relatedWorkshops,
  byId, byTranId, byPaymentId, all, forUser, holding, activeFor, hasPaid, update, reserveSeat,
};
