'use strict';

/**
 * Sign-up abuse, from what the request itself shows.
 *
 * One mailbox can produce an unlimited number of addresses (dots, plus tags, sub-addressing),
 * and a throwaway domain can produce an unlimited number of mailboxes. Counting raw
 * addresses therefore counts nothing. What is counted here is the identity behind the
 * address, the domain it came from, the shape of the form that was submitted, and the phone
 * prefix - all of them keyed hashes by the time they are stored, so a count never holds a
 * person's address.
 */

/**
 * Domains that exist to hand out a mailbox for a few minutes. A short, fixed list of the
 * long-standing ones: it is data, it never reaches out, and it is deliberately not a
 * complete list, because the shape test below catches the rest of the family.
 */
const DISPOSABLE = new Set([
  '0-mail.com', '10minutemail.com', '20minutemail.com', '33mail.com', 'anonbox.net', 'burnermail.io',
  'byom.de', 'dispostable.com', 'discard.email', 'disposablemail.com', 'dropmail.me', 'einrot.com',
  'emailondeck.com', 'emltmp.com', 'fakeinbox.com', 'fakemail.net', 'getairmail.com', 'getnada.com',
  'grr.la', 'guerrillamail.com', 'guerrillamail.info', 'guerrillamail.net', 'guerrillamailblock.com',
  'inboxkitten.com', 'jetable.org', 'luxusmail.org', 'mailcatch.com', 'maildrop.cc', 'mailinator.com',
  'mailnesia.com', 'mailsac.com', 'mintemail.com', 'moakt.com', 'mohmal.com', 'mytemp.email',
  'nowmymail.com', 'pokemail.net', 'sharklasers.com', 'spam4.me', 'spamgourmet.com', 'spambog.com',
  'temp-mail.org', 'tempail.com', 'tempinbox.com', 'tempmail.com', 'tempmail.net', 'tempmailo.com',
  'tempr.email', 'throwawaymail.com', 'tmpmail.org', 'trashmail.com', 'trashmail.de', 'vomoto.com',
  'yopmail.com', 'yopmail.net', 'zetmail.com'
]);

/** Mailbox providers whose domain says nothing: billions of people share each one. */
const COMMON = new Set([
  'gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'hotmail.co.uk', 'live.com', 'msn.com',
  'yahoo.com', 'yahoo.co.uk', 'yahoo.co.jp', 'icloud.com', 'me.com', 'mac.com', 'aol.com', 'gmx.de',
  'gmx.net', 'web.de', 'protonmail.com', 'proton.me', 'pm.me', 'mail.com', 'mail.ru', 'yandex.ru',
  'zoho.com', 'qq.com', '163.com', '126.com', 'naver.com', 'daum.net', 'orange.fr', 'free.fr',
  'libero.it', 'bluewin.ch', 't-online.de', 'comcast.net', 'verizon.net', 'btinternet.com', 'sky.com'
]);

/** Providers that ignore dots in the local part, so "a.b@" and "ab@" are one mailbox. */
const DOTLESS = new Set(['gmail.com', 'googlemail.com']);

/** Top-level domains handed out free in bulk; throwaway domains cluster in them. */
const FREE_TLD = new Set(['tk', 'ml', 'ga', 'cf', 'gq', 'buzz', 'click', 'rest', 'top']);

const EMAIL = /^[^\s@]{1,64}@[a-z0-9.-]{3,253}$/i;
const LOCAL_SEQUENCE = /^(.{1,60}?)(\d{1,10})$/;
const VOWEL = /[aeiouy]/;

/**
 * One mailbox, written the same way however it was typed: case folded, plus tag removed,
 * dots removed where the provider ignores them.
 * @returns {string} '' when the value is not an address
 */
function normalizeEmail(address) {
  if (typeof address !== 'string' || address.length === 0 || address.length > 320) return '';
  const value = address.trim().toLowerCase();
  if (!EMAIL.test(value)) return '';
  const at = value.lastIndexOf('@');
  let local = value.slice(0, at);
  const domain = value.slice(at + 1);
  const plus = local.indexOf('+');
  if (plus > 0) local = local.slice(0, plus);
  if (DOTLESS.has(domain)) local = local.split('.').join('');
  if (local.length === 0) return '';
  return local + '@' + domain;
}

/** The domain of an address, '' when there is none. */
function domainOf(address) {
  const value = normalizeEmail(address);
  if (value === '') return '';
  return value.slice(value.lastIndexOf('@') + 1);
}

/**
 * Why a domain looks like a throwaway one, or '' when nothing says it does.
 * Shape, not reputation: the package never looks a domain up on the request path.
 */
function disposableReason(domain, extra) {
  if (domain === '' || COMMON.has(domain)) return '';
  if (DISPOSABLE.has(domain) || (extra !== null && extra.has(domain))) return 'known throwaway domain';
  const dot = domain.lastIndexOf('.');
  if (dot === -1) return '';
  const tld = domain.slice(dot + 1);
  const label = domain.slice(0, dot);
  if (FREE_TLD.has(tld) && label.length <= 20) return 'free bulk top-level domain .' + tld;
  // A registrable label of random characters: no vowel at all, or digits mixed through a long label.
  if (label.length >= 10 && label.indexOf('.') === -1) {
    if (!VOWEL.test(label)) return 'no vowel in the domain label';
    let digits = 0;
    for (let i = 0; i < label.length; i++) { const c = label.charCodeAt(i); if (c >= 48 && c <= 57) digits++; }
    if (digits >= 4 && digits * 2 >= label.length) return 'digit-filled domain label';
  }
  return '';
}

/**
 * The part of an address that stays the same across a numbered series: "user17@x.com" and
 * "user18@x.com" both give "user@x.com". '' when the address is not numbered.
 */
function seriesOf(normalized) {
  if (normalized === '') return '';
  const at = normalized.lastIndexOf('@');
  const m = LOCAL_SEQUENCE.exec(normalized.slice(0, at));
  if (m === null || m[1].length < 2) return '';
  return m[1] + '@' + normalized.slice(at + 1);
}

/** Does a local part look machine-made: long, no vowel, or a run of random-looking characters? */
function generatedName(name) {
  if (typeof name !== 'string' || name.length < 8 || name.length > 64) return '';
  const core = name.split('+')[0];
  if (!/^[a-z0-9._-]{8,64}$/i.test(core)) return '';
  const letters = core.replace(/[^a-z]/gi, '');
  if (letters.length >= 8 && !VOWEL.test(letters)) return 'no vowel';
  let digits = 0;
  for (let i = 0; i < core.length; i++) { const c = core.charCodeAt(i); if (c >= 48 && c <= 57) digits++; }
  if (core.length >= 12 && digits >= 6) return 'digit-filled';
  return '';
}

/**
 * The country and operator prefix of a phone number: enough to see one block of numbers
 * being used, not enough to identify anybody.
 */
function phonePrefix(value) {
  if (typeof value !== 'string' || value.length < 7 || value.length > 24) return '';
  let digits = '';
  for (let i = 0; i < value.length && digits.length < 16; i++) {
    const c = value.charCodeAt(i);
    if (c >= 48 && c <= 57) digits += value[i];
    else if (c !== 43 && c !== 45 && c !== 32 && c !== 40 && c !== 41 && c !== 46) return '';
  }
  if (digits.length < 7) return '';
  return digits.slice(0, 6);
}

/**
 * The shape of a submitted form: which fields it had and how long each value was, in rough
 * buckets. Two sign-ups filled in by a person differ here; a thousand made by one script
 * do not. No value is part of the result.
 */
function shapeOf(obj) {
  const keys = Object.keys(obj);
  if (keys.length === 0 || keys.length > 60) return '';
  const parts = [];
  for (let i = 0; i < keys.length && i < 40; i++) {
    const k = keys[i];
    const v = obj[k];
    let bucket;
    if (typeof v === 'string') bucket = v.length === 0 ? 'e' : (v.length < 8 ? 's' : (v.length < 24 ? 'm' : 'l'));
    else if (typeof v === 'number') bucket = 'n';
    else if (typeof v === 'boolean') bucket = 'b';
    else if (v === null || v === undefined) bucket = 'z';
    else bucket = 'o';
    parts.push(k.length > 32 ? k.slice(0, 32) : k, bucket);
  }
  parts.sort();
  return parts.join(',');
}

module.exports = {
  normalizeEmail, domainOf, disposableReason, seriesOf, generatedName, phonePrefix, shapeOf,
  DISPOSABLE, COMMON
};
