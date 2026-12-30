/** The first workshops, so a new installation has a catalogue to show. */
function futureDate(daysFromNow) {
  const d = new Date();
  d.setDate(d.getDate() + daysFromNow);
  return d.toISOString().slice(0, 10);
}

// Prices are in BDT: both SSLCommerz and bKash settle in Bangladeshi Taka.
module.exports = [
  {
    title: 'Leadership Essentials', workshop_date: futureDate(24), capacity: 20, price: 4500,
    description: 'A one-day intensive on modern leadership practice for team leads and new managers. Covers delegation, feedback conversations, and running a team through change.',
    location: 'Gulshan Training Centre, Dhaka', instructor: 'Farhana Rahman', start_time: '09:30', end_time: '17:00', level: 'Intermediate',
  },
  {
    title: 'Data Analytics Bootcamp', workshop_date: futureDate(31), capacity: 15, price: 7500,
    description: 'Hands-on workshop covering practical analytics: cleaning real datasets, building dashboards, and presenting findings that a board will actually act on.',
    location: 'Banani Corporate Hub, Dhaka', instructor: 'Tanvir Hasan', start_time: '09:00', end_time: '17:30', level: 'Beginner',
  },
  {
    title: 'Corporate Communication Skills', workshop_date: futureDate(45), capacity: 25, price: 3500,
    description: 'Sharpen professional writing, presentation delivery, and client-facing communication. Includes a filmed practice session with individual feedback.',
    location: 'Motijheel Business Centre, Dhaka', instructor: 'Nusrat Jahan', start_time: '10:00', end_time: '16:00', level: 'Beginner',
  },
  {
    title: 'Project Management Fundamentals', workshop_date: futureDate(59), capacity: 20, price: 6000,
    description: 'Introductory workshop on PM frameworks (Agile and Waterfall) with case studies drawn from local industry. Preparation towards PMP/CAPM foundations.',
    location: 'Gulshan Training Centre, Dhaka', instructor: 'Imran Kabir', start_time: '09:30', end_time: '17:00', level: 'Intermediate',
  },
  {
    title: 'Negotiation & Client Retention', workshop_date: futureDate(38), capacity: 12, price: 8500,
    description: 'A practical negotiation lab for account managers and sales leads. Role-play driven, with a focus on renewals and difficult pricing conversations.',
    location: 'Bashundhara Conference Suite, Dhaka', instructor: 'Sabrina Alam', start_time: '09:30', end_time: '16:30', level: 'Advanced',
  },
  {
    title: 'Cybersecurity Awareness for Teams', workshop_date: futureDate(17), capacity: 30, price: 2500,
    description: 'Non-technical security training for the whole organisation: phishing, password hygiene, device policy, and what to do in the first hour of an incident.',
    location: 'Online (Live)', instructor: 'Rakib Chowdhury', start_time: '14:00', end_time: '17:00', level: 'Beginner',
  },
];
