'use strict';

/**
 * Sign-in, sessions, sign-up and the authorization signals a firewall can see.
 *
 * The package does not hold the user table, so it never says who somebody is. What it does
 * hold is every attempt: which account was tried, from which client, how it ended, which
 * password digest it carried, which session cookie came back. From those it recognises the
 * attacks that do not need the user table to be seen - one client trying many accounts, one
 * password tried across many accounts, one account under pressure from many clients, a
 * token that can never verify whatever the key is, a sign-in that hands back the same
 * session identifier the client arrived with, a hundred sign-ups cut from one template.
 *
 * What it knows for certain it refuses: a token whose header says `alg: none`, a token that
 * brings its own key, a value that is not a token at all. What a real person could also do
 * it slows down, with a wait that grows and that a person passes. What needs the
 * application's own model - who owns record 4711, which tenant this path belongs to, whether
 * `role` in that body is allowed - it reports and never refuses.
 *
 * Nothing here holds a password, a token or an address: everything stored is a keyed hash
 * made with the deployment's secret, and nothing that reaches a log or an event contains a
 * credential.
 */

const R = require('../core/request');
const { LOC } = require('../loc');
const { DistinctWindow, Marks } = require('../auth/track');
const tokens = require('../auth/tokens');
const sessions = require('../auth/sessions');
const signup = require('../auth/signup');
const authz = require('../auth/authz');

const CTX = Symbol.for('ironwall.context');

// Which key a wait belongs to: the account that is under pressure, the password that is being
// sprayed, or the client that is doing the trying.
const ACCOUNT_RULES = new Set(['auth.account-pressure']);
const PASSWORD_RULES = new Set(['auth.password-spraying']);
const SIGNUP_PATH = /(?:^|\/)(?:sign-?up|register|registration|create-?account|new-?account|join|onboarding|users|accounts|customers|members|subscribers)(?:$|[\/?.])/i;
const SIGNIN_PATH = /(?:^|\/)(?:log-?in|sign-?in|sessions?|authenticate|authorize|token|oauth\d?|refresh)(?:$|[\/?.])/i;
const REFRESH_PATH = /(?:^|\/)(?:refresh|renew|logout|log-?out|sign-?out|revoke|introspect)(?:$|[\/?.])/i;
const OWNER_SEGMENT = new Set(['users', 'user', 'accounts', 'account', 'profiles', 'profile', 'members', 'customers', 'me']);

const PASSWORD_FIELD = new Set(['password', 'passwd', 'passphrase', 'pass', 'pwd', 'secret', 'credential',
  'currentpassword', 'newpassword', 'oldpassword', 'password1', 'password2', 'confirmpassword']);
const ACCOUNT_FIELD = new Set(['email', 'emailaddress', 'mail', 'username', 'user', 'userid', 'login',
  'identifier', 'account', 'phone', 'phonenumber', 'mobile', 'msisdn', 'handle']);
const PHONE_FIELD = new Set(['phone', 'phonenumber', 'mobile', 'msisdn', 'tel', 'telephone']);

const DAY = 86400000;
const OBSERVE_REPEAT_MS = 600000; // the same report about the same client at most this often
const MAX_PENDING = 4;

/** Headers whose whole value is one credential the sender chose. */
const KEY_HEADERS = ['authorization', 'x-api-key', 'x-apikey', 'api-key', 'apikey', 'x-auth-token', 'x-access-token', 'x-session-token'];
/** Characters of a Basic credential that are decoded; a longer one is nothing a server accepts. */
const BASIC_MAX = 340;

const DEFAULTS = {
  signIn: { windowMs: 600000, failures: 4, accountClients: 5, globalFailures: 500, minDelayMs: 2000, maxDelayMs: 60000 },
  stuffing: { accounts: 8, successRate: 0.25 },
  spraying: { windowMs: 1800000, accounts: 6 },
  tokens: { skewMs: 120000, maxLength: 8192, keyIds: [] },
  sessions: { maxAgeMs: 30 * DAY, minLength: 16 },
  signup: { windowMs: 3600000, perClient: 5, perDomain: 20, perPhone: 10, spike: 60, repeats: 3, disposable: [] },
  authorization: { walk: 10 },
  maxKeys: 20000
};

function positive(value, where) {
  if (typeof value !== 'number' || !isFinite(value) || value <= 0) throw new TypeError('ironwall: ' + where + ' must be a positive number');
  return value;
}

function stringList(value, where) {
  if (!Array.isArray(value)) throw new TypeError('ironwall: ' + where + ' must be an array of strings');
  const out = [];
  for (const item of value) {
    if (typeof item !== 'string' || item.length === 0 || item.length > 253) throw new TypeError('ironwall: ' + where + ' must be an array of non-empty strings');
    out.push(item.toLowerCase());
  }
  return out;
}

function resolve(options) {
  const out = {};
  for (const key of Object.keys(DEFAULTS)) {
    const d = DEFAULTS[key];
    out[key] = typeof d === 'object' ? Object.assign({}, d) : d;
  }
  if (options === undefined || options === null) return out;
  if (typeof options !== 'object' || Array.isArray(options)) throw new TypeError('ironwall: auth must be an object, true or false');
  for (const key of Object.keys(options)) {
    if (!Object.prototype.hasOwnProperty.call(DEFAULTS, key)) throw new TypeError('ironwall: unknown option "auth.' + key + '"');
    const given = options[key];
    if (typeof DEFAULTS[key] === 'number') { out[key] = positive(given, 'auth.' + key); continue; }
    if (given === null || typeof given !== 'object' || Array.isArray(given)) throw new TypeError('ironwall: auth.' + key + ' must be an object');
    for (const inner of Object.keys(given)) {
      if (!Object.prototype.hasOwnProperty.call(DEFAULTS[key], inner)) throw new TypeError('ironwall: unknown option "auth.' + key + '.' + inner + '"');
      const where = 'auth.' + key + '.' + inner;
      const value = given[inner];
      if (inner === 'keyIds' || inner === 'disposable') out[key][inner] = stringList(value, where);
      else if (inner === 'successRate') {
        if (typeof value !== 'number' || !(value >= 0 && value <= 1)) throw new TypeError('ironwall: ' + where + ' must be between 0 and 1');
        out[key][inner] = value;
      } else out[key][inner] = positive(value, where);
    }
  }
  if (out.signIn.maxDelayMs < out.signIn.minDelayMs) throw new TypeError('ironwall: auth.signIn.maxDelayMs must not be below auth.signIn.minDelayMs');
  return out;
}

/**
 * The client an attempt is counted against: the account when the application has already
 * authenticated one, otherwise the address.
 *
 * Never the device. That is a keyed hash of User-Agent, the language and encoding headers
 * and the sec-ch-ua ones, all of which the caller writes: one more byte of User-Agent per
 * request is a fresh key, and the counters that matter here (accounts tried from one client,
 * failures for one account and client, sign-ups in a window) would never leave one. The
 * device survives as a stand-in only where there is no address at all, where the alternative
 * is a single bucket for every caller and a hold on all of them.
 *
 * Many households and offices do share an address. What keeps that bearable is not a header:
 * the waits start at a few seconds and are per account-and-client pair, and a sign-in that
 * works clears the hold on the address at once.
 */
function clientOf(guard, ctx) {
  if (!ctx.limited) return '';
  const who = R.identity(guard, ctx);
  if (who !== null) return 'u:' + who.user;
  return ctx.ipKey === '' || ctx.ipKey === 'unknown' ? 'd:' + R.device(guard, ctx) : 'ip:' + ctx.ipKey;
}

/** Growing wait: every failure past the threshold doubles it, up to the ceiling. */
function backoffMs(over, settings) {
  const steps = Math.max(0, Math.min(over, 8));
  return Math.min(settings.minDelayMs * Math.pow(2, steps), settings.maxDelayMs);
}

module.exports = {
  name: 'auth',

  rules: [
    // ---- sign-in pressure: shaped like a limit, so it answers 429 and the client passes after the wait
    { id: 'auth.sign-in-backoff', title: 'repeated failed sign-ins for one account from one client', spec: 'AUTH-03',
      certainty: 'strong', state: 'block', category: 'credential', status: 429, strikes: 0, weight: 30 },
    { id: 'auth.account-pressure', title: 'one account failing from many different clients', spec: 'AUTH-03',
      certainty: 'strong', state: 'block', category: 'credential', status: 429, strikes: 0, weight: 30 },
    { id: 'auth.failure-surge', title: 'failed sign-ins across all clients above the ceiling', spec: 'AUTH-03',
      certainty: 'app', category: 'credential', weight: 10 },
    { id: 'auth.credential-stuffing', title: 'many accounts tried from one client with almost no success', spec: 'AUTH-04',
      certainty: 'strong', state: 'block', category: 'credential', status: 429, strikes: 0, weight: 35 },
    { id: 'auth.password-spraying', title: 'one password tried across many accounts', spec: 'AUTH-05',
      certainty: 'strong', state: 'block', category: 'credential', status: 429, strikes: 0, weight: 35 },
    { id: 'auth.signin-response-differs', title: 'failed sign-ins answered differently for different accounts', spec: 'AUTH-09',
      certainty: 'app', category: 'recon', weight: 10 },

    // ---- credentials: what the value itself says, before anything tries to verify it
    { id: 'auth.credential-injection', title: 'an injection payload inside a decoded Basic credential', spec: 'AUTH-07',
      certainty: 'confirmed', category: 'credential', status: 401, strikes: 5, weight: 100 },
    { id: 'auth.placeholder-key', title: 'a credential that cannot be valid: a placeholder, an unfilled template or a redacted key', spec: 'AUTH-07',
      certainty: 'confirmed', category: 'credential', status: 401, strikes: 3, weight: 100 },

    // ---- tokens: what can never verify, whatever the key is
    { id: 'auth.token-alg-none', title: 'token header asks for no signature', spec: ['SESS-04', 'SESS-12'],
      certainty: 'confirmed', category: 'credential', status: 401, strikes: 10, weight: 100 },
    { id: 'auth.token-embedded-key', title: 'token brings the key it wants to be checked with', spec: 'SESS-12',
      certainty: 'confirmed', category: 'credential', status: 401, strikes: 10, weight: 100 },
    { id: 'auth.token-malformed', title: 'credential is shaped like a token but cannot be one', spec: 'SESS-04',
      certainty: 'confirmed', category: 'credential', status: 401, strikes: 2, weight: 100 },
    { id: 'auth.token-unknown-kid', title: 'token names a key id that is not in the configured set', spec: 'SESS-12',
      certainty: 'confirmed', category: 'credential', status: 401, strikes: 3, weight: 100 },
    { id: 'auth.token-expired', title: 'token expiry has passed by more than the clock skew', spec: 'SESS-04',
      certainty: 'app', category: 'credential', weight: 10 },
    { id: 'auth.token-mismatch', title: 'the bearer token and the session cookie name different subjects', spec: 'SESS-04',
      certainty: 'app', category: 'credential', weight: 15 },
    { id: 'auth.token-in-url', title: 'a credential travelled in the URL or the referrer', spec: 'SESS-10',
      certainty: 'app', category: 'credential', weight: 10 },

    // ---- sessions, as far as the headers show them
    { id: 'auth.session-fixation', title: 'a sign-in kept the session identifier the client arrived with', spec: 'SESS-01',
      certainty: 'app', category: 'session', weight: 20 },
    { id: 'auth.session-weak-id', title: 'session identifier is short, counted or readable', spec: 'SESS-01',
      certainty: 'app', category: 'session', weight: 20 },
    { id: 'auth.session-cookie-weak', title: 'session cookie leaves without HttpOnly, SameSite or Secure', spec: 'SESS-01',
      certainty: 'app', category: 'session', weight: 10 },
    { id: 'auth.session-long-lived', title: 'session cookie asks to live longer than the limit', spec: 'SESS-02',
      certainty: 'app', category: 'session', weight: 10 },

    // ---- sign-up abuse
    { id: 'auth.signup-burst', title: 'more sign-ups from one client than a person makes', spec: ['SIGNUP-01', 'SIGNUP-09'],
      certainty: 'strong', state: 'block', category: 'abuse', status: 429, strikes: 0, weight: 30 },
    { id: 'auth.signup-repeat', title: 'sign-ups cut from one template: same shape, numbered addresses or one password', spec: ['SIGNUP-10', 'AUTH-17'],
      certainty: 'strong', state: 'block', category: 'abuse', status: 429, strikes: 0, weight: 30 },
    { id: 'auth.signup-domain-burst', title: 'many sign-ups sharing one uncommon mail domain or phone prefix', spec: 'SIGNUP-01',
      certainty: 'app', category: 'abuse', weight: 15 },
    { id: 'auth.signup-disposable', title: 'sign-up from a throwaway mail domain', spec: 'SIGNUP-05',
      certainty: 'app', category: 'abuse', weight: 15 },
    { id: 'auth.signup-spike', title: 'a surge of sign-ups: stricter sign-up checks are in force', spec: 'SIGNUP-09',
      certainty: 'app', category: 'abuse', weight: 10 },

    // ---- authorization signals: reported, because only the application can judge them
    { id: 'auth.id-enumeration', title: 'a client walked a run of neighbouring identifiers and was refused', spec: 'AUTHZ-06',
      certainty: 'app', category: 'recon', weight: 20 },
    { id: 'auth.foreign-object-id', title: 'a signed-in caller read a record addressed to another account', spec: 'AUTHZ-02',
      certainty: 'app', category: 'recon', weight: 15 },
    { id: 'auth.privilege-field', title: 'a request body sets a role, permission or other privilege field', spec: 'AUTHZ-09',
      certainty: 'app', category: 'privilege', weight: 15 },
    { id: 'auth.tenant-mismatch', title: 'the tenant in the request is not the tenant the caller is signed in to', spec: 'AUTHZ-05',
      certainty: 'app', category: 'privilege', weight: 20 }
  ],

  configure(options) {
    return resolve(options);
  },

  create(guard, settings) {
    return new Auth(guard, settings);
  }
};

class Auth {
  constructor(guard, settings) {
    this.guard = guard;
    this.s = settings;
    const max = settings.maxKeys;
    const si = settings.signIn;
    // Who tried what, and how it ended.
    this.byClient = new DistinctWindow(si.windowMs, max, 64);      // client -> accounts tried
    this.byAccount = new DistinctWindow(si.windowMs, max, 64);     // account -> clients that tried it
    this.byPair = new DistinctWindow(si.windowMs, max, 2);         // account+client -> failures
    this.byPassword = new DistinctWindow(settings.spraying.windowMs, max, 64); // password digest -> accounts
    this.global = new DistinctWindow(si.windowMs, 4, 1);
    // Sign-ups.
    this.signupClient = new DistinctWindow(settings.signup.windowMs, max, 64);
    this.signupDomain = new DistinctWindow(settings.signup.windowMs, max, 64);
    this.signupPhone = new DistinctWindow(settings.signup.windowMs, max, 64);
    this.signupShape = new DistinctWindow(settings.signup.windowMs, max, 8);
    this.signupSeries = new DistinctWindow(settings.signup.windowMs, max, 32);
    this.signupGlobal = new DistinctWindow(settings.signup.windowMs, 4, 4096);
    // What is known about a client right now, and what still has to be reported.
    this.flags = new Marks(Math.min(max, 20000));
    this.pending = new Marks(Math.min(max, 10000));
    this.reported = new Marks(Math.min(max, 20000));
    this.walks = new Marks(Math.min(max, 20000));
    this.parity = new Marks(2048);
    this.seenKids = new Set();
    this.tokenCache = new Map();
    this.spikeUntil = 0;
    this.counters = { signIns: 0, failures: 0, signUps: 0, tokensRefused: 0, observations: 0 };
    this.keyIds = settings.tokens.keyIds.length === 0 ? null : new Set(settings.tokens.keyIds);
    this.extraDisposable = settings.signup.disposable.length === 0 ? null : new Set(settings.signup.disposable);
    this.accountFields = guard.cfg.authLimit !== null ? guard.cfg.authLimit.accountFields : ACCOUNT_FIELD;
  }

  // ---------------------------------------------------------------------------------------
  // Startup
  // ---------------------------------------------------------------------------------------

  start(report) {
    report.add({
      module: 'auth', level: 'ok', check: 'sign-in protection',
      detail: 'credential stuffing, password spraying and per-account pressure are counted on sign-in routes; a client past the limit waits ' +
        Math.round(this.s.signIn.minDelayMs / 1000) + 's, doubling to ' + Math.round(this.s.signIn.maxDelayMs / 1000) + 's'
    });
    if (this.guard.cfg.authLimit === null) {
      report.add({ module: 'auth', level: 'warn', check: 'sign-in routes', detail: 'authLimit is off, so sign-in routes are recognised by this module alone and the core failure counters are not kept' });
    }
    if (this.keyIds === null) {
      report.decision({
        id: 'auth.token-key-ids', module: 'auth',
        question: 'Which key ids may sign your tokens? Without the set, a token naming an unknown key id cannot be told from a valid one.',
        suggestion: 'auth: { tokens: { keyIds: ["2024-09", "2025-03"] } } - then a token naming any other key id is refused.',
        evidence: 'alg: none, tokens that bring their own key (jku, jwk, x5u, x5c) and tokens that are not tokens are already refused.'
      });
    }
    report.decision({
      id: 'auth.authorization-signals', module: 'auth',
      question: 'Object ownership, tenant isolation and privilege fields need your data model. Should ironwall keep reporting them, or do you want them enforced on named routes?',
      suggestion: 'Leave them reporting until the events are quiet, then move the rules you trust: rules: { modes: { "auth.tenant-mismatch": "block" } }.',
      evidence: 'auth.id-enumeration, auth.foreign-object-id, auth.privilege-field and auth.tenant-mismatch report and never refuse.'
    });
    report.decision({
      id: 'auth.token-expiry', module: 'auth',
      question: 'An expired token is readable without a key. Should ironwall refuse it, or leave expiry to the application?',
      suggestion: 'Refuse once you know no route accepts an expired token on purpose: rules: { modes: { "auth.token-expired": "block" } }.',
      evidence: 'Refresh, logout and revoke routes are left alone either way.'
    });
  }

  // ---------------------------------------------------------------------------------------
  // The request path
  // ---------------------------------------------------------------------------------------

  /** @returns {object|null} */
  head(ctx) {
    // Gate: a request that carries no credential and belongs to no watched client costs two reads.
    if (this.flags.size !== 0 && ctx.isAuthRoute) {
      const f = this._flagged(ctx);
      if (f !== null) return f;
    }
    if (this.pending.size !== 0) {
      const p = this._drain(ctx);
      if (p !== null) return p;
    }
    const c = this._credentials(ctx);
    if (c !== null) return c;
    return this._tokens(ctx);
  }

  /** @returns {object|null} */
  body(ctx, data, kind) {
    const stateChanging = R.isStateChanging(ctx.req.method);
    if (!ctx.isAuthRoute && !stateChanging) return null;
    const obj = R.bodyObject(data, kind);
    if (obj === null) return null;
    const isSignup = this._isSignup(ctx, obj);
    if (isSignup) {
      const f = this._signup(ctx, obj);
      if (f !== null) return f;
    } else if (ctx.isAuthRoute || this._hasPassword(obj) !== '') {
      const f = this._signIn(ctx, obj);
      if (f !== null) return f;
    }
    return stateChanging ? this._privilege(ctx, obj) : null;
  }

  response(ctx, res, status) {
    let header;
    try { header = res.getHeader('set-cookie'); } catch (_) { header = undefined; }
    const signIn = ctx.authSignIn === true;
    if (header === undefined && !signIn) return;
    const now = Date.now();
    const out = sessions.outgoing(header);
    let rotated = false;
    for (let i = 0; i < out.length; i++) {
      const cookie = out[i];
      if (!sessions.isSessionCookie(cookie.name)) continue;
      if (sessions.isDeletion(cookie, now)) continue;
      const incoming = R.cookies(ctx).get(cookie.name);
      if (incoming === undefined || incoming !== cookie.value) rotated = true;
      const missing = sessions.missingAttributes(cookie, ctx.secure);
      if (missing !== '') this._later(ctx, 'auth.session-cookie-weak', cookie.name.slice(0, 40) + ' is sent without ' + missing);
      const life = sessions.lifetime(cookie, now);
      if (life > this.s.sessions.maxAgeMs) {
        this._later(ctx, 'auth.session-long-lived', cookie.name.slice(0, 40) + ' lives ' + Math.round(life / DAY) + ' days');
      }
      const weak = sessions.weakIdentifier(cookie.value, this.s.sessions.minLength);
      if (weak !== '') this._later(ctx, 'auth.session-weak-id', cookie.name.slice(0, 40) + ': ' + weak);
    }
    if (signIn && status < 400 && !rotated && this._carriesSession(ctx)) {
      this._later(ctx, 'auth.session-fixation', 'the sign-in answered ' + status + ' and kept the session identifier the request arrived with');
    }
    if (signIn && status >= 400) this._parity(ctx, res, status);
  }

  done(ctx, status) {
    if (ctx.authSignIn === true) this._signInDone(ctx, status);
    else if (ctx.authSignup === true) this._signupDone(ctx, status);
    this._authorizationDone(ctx, status);
  }

  sweep(now) {
    for (const table of [this.byClient, this.byAccount, this.byPair, this.byPassword, this.global,
      this.signupClient, this.signupDomain, this.signupPhone, this.signupShape, this.signupSeries, this.signupGlobal]) table.sweep(now);
    for (const marks of [this.flags, this.pending, this.reported, this.walks, this.parity]) marks.sweep(now);
    if (this.tokenCache.size > 256) this.tokenCache.clear();
    if (this.seenKids.size > 64) this.seenKids.clear();
    if (this.spikeUntil !== 0 && now >= this.spikeUntil) this.spikeUntil = 0;
  }

  // ---------------------------------------------------------------------------------------
  // Credential headers
  // ---------------------------------------------------------------------------------------

  /** The credential headers, judged on what they carry rather than on what they claim. @returns {object|null} */
  _credentials(ctx) {
    const headers = ctx.req.headers;
    for (let i = 0; i < KEY_HEADERS.length; i++) {
      const name = KEY_HEADERS[i];
      const value = headers[name];
      if (typeof value !== 'string') continue;
      // A client whose key is wrong gets a 401 from the application; a client whose key cannot
      // be a key never had one, so nothing it is doing here is a request that was meant to work.
      const why = tokens.placeholderKey(value);
      if (why !== '') {
        this.counters.tokensRefused++;
        return { id: 'auth.placeholder-key', status: 401, strikes: 3, detail: name + ' ' + why };
      }
      if (name === 'authorization') {
        const f = this._basic(ctx, value);
        if (f !== null) return f;
      }
    }
    return null;
  }

  /**
   * A Basic credential is base64, so the header scan sees only the encoding, and both halves
   * reach the application's user lookup unread. The core scan is handed the user name alone
   * (ctx.basicUser), so the password is scanned here - and the user name too wherever that
   * scan does not run.
   * @returns {object|null}
   */
  _basic(ctx, value) {
    const cred = tokens.basicCredential(value, BASIC_MAX);
    if (cred === null) return null;
    const engine = this.guard.engine;
    const scanned = ctx.basicUser.length !== 0 && this.guard.cfg.inspectHeaders;
    const out = [];
    for (let half = scanned ? 1 : 0; half < 2; half++) {
      const part = half === 0 ? cred.user : cred.pass;
      if (part.length === 0) continue;
      out.length = 0;
      const score = engine.scan(part, LOC.HEADER, false, out, ctx.skipRules);
      if (score < ctx.blockScore) continue;
      let top = out[0];
      for (let i = 1; i < out.length; i++) if (out[i].score > top.score) top = out[i];
      this.counters.tokensRefused++;
      // The matched text is a decoded password: the rule that matched is named, the value is not.
      return { id: 'auth.credential-injection', status: 401, strikes: 5,
        detail: 'the decoded Basic ' + (half === 0 ? 'user name' : 'password') + ' matches ' + top.id };
    }
    return null;
  }

  // ---------------------------------------------------------------------------------------
  // Tokens
  // ---------------------------------------------------------------------------------------

  _facts(token) {
    const cached = this.tokenCache.get(token);
    if (cached !== undefined) return cached;
    const facts = tokens.inspect(token, this.s.tokens.maxLength);
    if (token.length <= 1024) {
      if (this.tokenCache.size >= 256) this.tokenCache.clear();
      this.tokenCache.set(token, facts);
    }
    return facts;
  }

  /** What a token says about itself, wherever it came from. @returns {object|null} a finding */
  _judge(ctx, facts, where) {
    if (facts === null) return null;
    if (facts.embedded !== '') {
      this.counters.tokensRefused++;
      return { id: 'auth.token-embedded-key', status: 401, strikes: 10, detail: where + ' token header carries ' + facts.embedded };
    }
    if (facts.problem === '' && facts.alg.toLowerCase() === 'none') {
      this.counters.tokensRefused++;
      return { id: 'auth.token-alg-none', status: 401, strikes: 10, detail: where + ' token asks for no signature' };
    }
    if (facts.problem !== '') {
      this.counters.tokensRefused++;
      return { id: 'auth.token-malformed', status: 401, strikes: 2, detail: where + ' token: ' + facts.problem };
    }
    if (facts.kid !== '') {
      if (this.keyIds !== null && !this.keyIds.has(facts.kid.toLowerCase())) {
        this.counters.tokensRefused++;
        return { id: 'auth.token-unknown-kid', status: 401, strikes: 3, detail: where + ' token names an unknown key id' };
      }
      if (this.seenKids.size < 64) this.seenKids.add(facts.kid.slice(0, 64));
    }
    if (facts.exp !== 0 && !REFRESH_PATH.test(ctx.pathLower)) {
      const past = ctx.now - (facts.exp * 1000 + this.s.tokens.skewMs);
      if (past > 0) return this._observe(ctx, 'auth.token-expired', where + ' token expired ' + Math.round(past / 1000) + 's ago');
    }
    return null;
  }

  _tokens(ctx) {
    const headers = ctx.req.headers;
    const auth = headers.authorization;
    const cookie = headers.cookie;
    const hasAuth = typeof auth === 'string' && auth.length > 24;
    const hasCookie = typeof cookie === 'string' && cookie.indexOf('eyJ') !== -1;
    const query = ctx.query;
    const hasQuery = query.length > 10 && (query.indexOf('eyJ') !== -1 || query.indexOf('token') !== -1 ||
      query.indexOf('key=') !== -1 || query.indexOf('session') !== -1 || query.indexOf('password') !== -1 || query.indexOf('secret') !== -1);
    if (!hasAuth && !hasCookie && !hasQuery) return null;

    let bearer = null;
    if (hasAuth) {
      const space = auth.indexOf(' ');
      if (space > 0 && space < 16) {
        const token = auth.slice(space + 1).trim();
        bearer = this._facts(token);
        const f = this._judge(ctx, bearer, 'bearer');
        if (f !== null) return f;
      }
    }
    if (hasCookie) {
      const list = tokens.credentialCookies(R.cookies(ctx), 8);
      for (let i = 0; i < list.length; i++) {
        const facts = this._facts(list[i][1]);
        if (facts === null) continue;
        const f = this._judge(ctx, facts, 'cookie ' + list[i][0].slice(0, 32));
        if (f !== null) return f;
        // The same request carrying two tokens that name different subjects: one of them is
        // being used in a place the application did not mean to read it.
        if (bearer !== null && bearer.problem === '' && facts.problem === '' && bearer.sub !== '' && facts.sub !== '' && bearer.sub !== facts.sub) {
          const f2 = this._observe(ctx, 'auth.token-mismatch', 'the bearer token and ' + list[i][0].slice(0, 32) + ' name different subjects');
          if (f2 !== null) return f2;
        }
      }
    }
    if (hasQuery) {
      const found = tokens.urlCredentials(query, 4);
      if (found.length !== 0) {
        const f = this._observe(ctx, 'auth.token-in-url', found[0].kind + ' in the query parameter "' + found[0].name + '" (' + found[0].length + ' characters)');
        if (f !== null) return f;
      }
    }
    const referer = headers.referer;
    if (typeof referer === 'string' && referer.length > 16 && referer.length < 2048) {
      const q = referer.indexOf('?');
      if (q !== -1) {
        const found = tokens.urlCredentials(referer.slice(q + 1), 4);
        if (found.length !== 0) return this._observe(ctx, 'auth.token-in-url', found[0].kind + ' in the referrer parameter "' + found[0].name + '"');
      }
    }
    return null;
  }

  // ---------------------------------------------------------------------------------------
  // Sign-in
  // ---------------------------------------------------------------------------------------

  _hasPassword(obj) {
    const keys = Object.keys(obj);
    for (let i = 0; i < keys.length && i < 60; i++) {
      const v = obj[keys[i]];
      if (typeof v === 'string' && v.length !== 0 && v.length <= 256 && PASSWORD_FIELD.has(authz.fold(keys[i]))) return v;
    }
    return '';
  }

  /** The account a body names, as the core sees it or, failing that, one level down. */
  _account(ctx, obj) {
    if (ctx.account !== '') return ctx.account.slice(8); // the core prefixes "account:"
    const keys = Object.keys(obj);
    for (let i = 0; i < keys.length && i < 60; i++) {
      const v = obj[keys[i]];
      const folded = authz.fold(keys[i]);
      if (typeof v === 'string' && v.length !== 0 && v.length <= 320 && (this.accountFields.has(keys[i].toLowerCase()) || ACCOUNT_FIELD.has(folded))) {
        return v.trim().toLowerCase().slice(0, 128);
      }
      if (v !== null && typeof v === 'object' && !Array.isArray(v) && (folded === 'user' || folded === 'account' || folded === 'data' || folded === 'attributes')) {
        const inner = Object.keys(v);
        for (let j = 0; j < inner.length && j < 40; j++) {
          const value = v[inner[j]];
          if (typeof value === 'string' && value.length !== 0 && value.length <= 320 && ACCOUNT_FIELD.has(authz.fold(inner[j]))) {
            return value.trim().toLowerCase().slice(0, 128);
          }
        }
      }
    }
    return '';
  }

  _isSignup(ctx, obj) {
    const path = ctx.pathLower;
    if (SIGNIN_PATH.test(path)) return false;
    if (!SIGNUP_PATH.test(path)) return false;
    const method = ctx.req.method;
    if (method !== 'POST' && method !== 'PUT') return false;
    return this._hasPassword(obj) !== '' || this._account(ctx, obj) !== '';
  }

  _signIn(ctx, obj) {
    const password = this._hasPassword(obj);
    const account = this._account(ctx, obj);
    if (password === '' && account === '') return null;
    const guard = this.guard;
    const now = ctx.now;
    ctx.authSignIn = true;
    ctx.authAccount = account === '' ? '' : R.hmac(guard, 'account\n' + account);
    ctx.authPassword = password === '' ? '' : R.hmac(guard, 'password\n' + password);
    ctx.authClient = clientOf(guard, ctx);
    ctx.authBase = this._coreFailures(ctx, account);
    this.counters.signIns++;

    // Decide from what earlier attempts recorded. Strongest evidence first.
    const client = ctx.authClient;
    if (client !== '') {
      const seen = this.byClient.get(client, now);
      if (seen !== null) {
        const distinct = seen.values.size + seen.over;
        const attempts = seen.ok + seen.bad;
        if (distinct >= this.s.stuffing.accounts && attempts > 0 && seen.ok / attempts <= this.s.stuffing.successRate) {
          return this._hold(ctx, 'auth.credential-stuffing', distinct + ' accounts tried from this client, ' + seen.ok + ' of ' + attempts + ' succeeded', seen.bad - this.s.stuffing.accounts);
        }
      }
    }
    if (ctx.authPassword !== '') {
      const sprayed = this.byPassword.distinct(ctx.authPassword, now);
      if (sprayed >= this.s.spraying.accounts) {
        return this._hold(ctx, 'auth.password-spraying', 'this password has been tried on ' + sprayed + ' accounts', sprayed - this.s.spraying.accounts);
      }
    }
    if (ctx.authAccount !== '') {
      const acct = this.byAccount.get(ctx.authAccount, now);
      if (acct !== null) {
        const clients = acct.values.size + acct.over;
        if (clients >= this.s.signIn.accountClients && acct.bad >= this.s.signIn.accountClients) {
          return this._hold(ctx, 'auth.account-pressure', 'this account has failed from ' + clients + ' different clients', acct.bad - this.s.signIn.accountClients);
        }
      }
      if (client !== '') {
        const pair = this.byPair.get(ctx.authAccount + '|' + client, now);
        if (pair !== null && pair.bad >= this.s.signIn.failures) {
          return this._hold(ctx, 'auth.sign-in-backoff', pair.bad + ' failed sign-ins for this account from this client', pair.bad - this.s.signIn.failures);
        }
      }
    }
    return null;
  }

  /** What the core counters say about failures that the application reported itself. */
  _coreFailures(ctx, account) {
    const guard = this.guard;
    if (guard.authFails === null || guard.authFails === undefined) return -1;
    const now = ctx.now;
    let total = guard.authFails.peek(ctx.ipKey, now);
    if (account !== '' && guard.accountFails) total += guard.accountFails.peek('account:' + account, now);
    return total;
  }

  _signInDone(ctx, status) {
    const guard = this.guard;
    const now = Date.now();
    const cfg = guard.cfg.authLimit;
    let failed = cfg !== null && cfg.failureStatuses.has(status);
    if (!failed && ctx.authBase >= 0) {
      // The application answered 200 and told the firewall itself (wall.recordAuthFailure).
      const account = ctx.account !== '' ? ctx.account.slice(8) : '';
      if (this._coreFailures({ ipKey: ctx.ipKey, now, account: ctx.account }, account) > ctx.authBase + 0.5) failed = true;
    }
    if (!failed && status >= 400) failed = status === 400 || status === 422 || status === 429;
    const ok = !failed;
    const account = ctx.authAccount || '';
    const client = ctx.authClient || '';
    if (failed) this.counters.failures++;

    if (client !== '') this.byClient.add(client, account, ok, now);
    if (account !== '') {
      this.byAccount.add(account, client, ok, now);
      if (client !== '') this.byPair.add(account + '|' + client, '', ok, now);
      if (failed && ctx.authPassword) this.byPassword.add(ctx.authPassword, account, ok, now);
    }
    if (failed) {
      const g = this.global.add('*', '', ok, now);
      if (g.bad === this.s.signIn.globalFailures) {
        this._later(ctx, 'auth.failure-surge', g.bad + ' failed sign-ins across all clients inside the window');
      }
    }
    if (ok) {
      // A success clears what was held against that pair: a person who finally typed it right.
      if (account !== '' && client !== '') this.byPair.add(account + '|' + client, '', true, now - this.s.signIn.windowMs - 1);
      if (client !== '') this.flags.delete('c\n' + ctx.ipKey);
      return;
    }
    this._raiseFlags(ctx, account, client, now);
  }

  /** Mark the client so the next attempt is answered before its body is read. */
  _raiseFlags(ctx, account, client, now) {
    const s = this.s.signIn;
    if (client !== '') {
      const seen = this.byClient.get(client, now);
      if (seen !== null) {
        const distinct = seen.values.size + seen.over;
        const attempts = seen.ok + seen.bad;
        if (distinct >= this.s.stuffing.accounts && attempts > 0 && seen.ok / attempts <= this.s.stuffing.successRate) {
          this._flag(ctx, 'auth.credential-stuffing', distinct + ' accounts tried from this client, ' + seen.ok + ' of ' + attempts + ' succeeded', seen.bad - this.s.stuffing.accounts);
          return;
        }
      }
    }
    if (ctx.authPassword) {
      const sprayed = this.byPassword.distinct(ctx.authPassword, now);
      if (sprayed >= this.s.spraying.accounts) {
        this._flag(ctx, 'auth.password-spraying', 'this password has been tried on ' + sprayed + ' accounts', sprayed - this.s.spraying.accounts);
        return;
      }
    }
    if (account === '') return;
    const acct = this.byAccount.get(account, now);
    if (acct !== null) {
      const clients = acct.values.size + acct.over;
      if (clients >= s.accountClients && acct.bad >= s.accountClients) {
        this._flag(ctx, 'auth.account-pressure', 'this account has failed from ' + clients + ' different clients', acct.bad - s.accountClients);
        return;
      }
    }
    if (client === '') return;
    const pair = this.byPair.get(account + '|' + client, now);
    if (pair !== null && pair.bad >= s.failures) {
      this._flag(ctx, 'auth.sign-in-backoff', pair.bad + ' failed sign-ins for this account from this client', pair.bad - s.failures);
    }
  }

  /**
   * The key a wait belongs to. Evidence about one account holds that account, whoever asks for
   * it next; evidence about a client holds that client, whichever account it tries next. Holding
   * the wrong one is how a protection starts turning away people it was never about.
   */
  _holdKey(ctx, rule) {
    if (ACCOUNT_RULES.has(rule)) return ctx.authAccount === '' || ctx.authAccount === undefined ? '' : 'a\n' + ctx.authAccount;
    if (PASSWORD_RULES.has(rule)) return ctx.authPassword === '' || ctx.authPassword === undefined ? '' : 'p\n' + ctx.authPassword;
    return ctx.ipKey === '' ? '' : 'c\n' + ctx.ipKey;
  }

  _flag(ctx, rule, detail, over) {
    const key = this._holdKey(ctx, rule);
    if (key === '') return;
    const wait = backoffMs(over, this.s.signIn);
    this.flags.set(key, { rule, detail, until: Date.now() + wait, wait }, Date.now() + this.s.signIn.windowMs);
  }

  _flagged(ctx) {
    for (const rule of ['', 'auth.account-pressure', 'auth.password-spraying']) {
      const key = this._holdKey(ctx, rule === '' ? 'auth.sign-in-backoff' : rule);
      if (key === '') continue;
      const f = this.flags.get(key, ctx.now);
      if (f === null) continue;
      // A wait on a client follows the address it was given to, a wait on an account or a
      // password follows the credential, whoever sends it. Neither is released by a header:
      // letting a changed User-Agent step past the wait handed every hold back for one byte.
      // What does end it early is a sign-in that works, which _signInDone clears.
      const left = f.until - ctx.now;
      if (left <= 0) continue; // the wait is over; the next failure makes a longer one
      return { id: f.rule, status: 429, strikes: 0, detail: f.detail, retryAfter: left };
    }
    return null;
  }

  /** Answer this attempt with the wait the evidence has earned. */
  _hold(ctx, rule, detail, over) {
    this._flag(ctx, rule, detail, over);
    return { id: rule, status: 429, strikes: 0, detail, retryAfter: backoffMs(over, this.s.signIn) };
  }

  // ---------------------------------------------------------------------------------------
  // Sign-up
  // ---------------------------------------------------------------------------------------

  _signup(ctx, obj) {
    const guard = this.guard;
    const now = ctx.now;
    const s = this.s.signup;
    const strict = this.spikeUntil > now;
    const raw = this._account(ctx, obj);
    const identity = signup.normalizeEmail(raw);
    const domain = identity === '' ? '' : identity.slice(identity.lastIndexOf('@') + 1);
    const idKey = identity === '' ? '' : R.hmac(guard, 'identity\n' + identity);
    const client = clientOf(guard, ctx);
    ctx.authSignup = true;
    ctx.authIdentity = idKey;
    ctx.authClient = client;
    this.counters.signUps++;

    const perClient = strict ? Math.max(1, Math.floor(s.perClient / 2)) : s.perClient;
    if (client !== '') {
      const seen = this.signupClient.get(client, now);
      const count = seen === null ? 0 : seen.ok + seen.bad;
      if (count >= perClient) {
        this.signupClient.add(client, idKey, true, now);
        return { id: 'auth.signup-burst', status: 429, strikes: 0, detail: count + ' sign-ups from this client inside the window' + (strict ? ' (stricter limits: a sign-up surge is in progress)' : ''), retryAfter: Math.min(s.windowMs, 60000) };
      }
    }
    // The same form filled in again and again, numbered addresses, or one password across accounts.
    const password = this._hasPassword(obj);
    const shape = signup.shapeOf(obj);
    const series = signup.seriesOf(identity);
    let repeat = '';
    if (client !== '') {
      if (shape !== '') {
        const e = this.signupShape.get(client + '|' + R.hmac(guard, 'shape\n' + shape), now);
        if (e !== null && e.ok + e.bad >= s.repeats) repeat = 'the same sign-up form shape ' + (e.ok + e.bad + 1) + ' times';
      }
      if (repeat === '' && series !== '') {
        const n = this.signupSeries.distinct(client + '|' + R.hmac(guard, 'series\n' + series), now);
        if (n >= s.repeats) repeat = 'numbered addresses in one series: ' + (n + 1) + ' of them';
      }
      if (repeat === '' && password !== '') {
        const digest = R.hmac(guard, 'password\n' + password);
        const n = this.signupSeries.distinct(client + '|p|' + digest, now);
        if (n >= s.repeats) repeat = 'one password across ' + (n + 1) + ' new accounts';
      }
    }
    this._countSignup(ctx, obj, identity, idKey, domain, shape, series, password, client, now);
    if (repeat !== '') {
      return { id: 'auth.signup-repeat', status: 429, strikes: 0, detail: repeat, retryAfter: Math.min(s.windowMs, 60000) };
    }
    const disposable = signup.disposableReason(domain, this.extraDisposable);
    if (disposable !== '') {
      const detail = 'sign-up from ' + domain.slice(0, 64) + ': ' + disposable;
      if (strict) return { id: 'auth.signup-disposable', status: 429, strikes: 0, detail: detail + ' (a sign-up surge is in progress)', retryAfter: 60000 };
      const f = this._observe(ctx, 'auth.signup-disposable', detail);
      if (f !== null) return f;
    }
    const generated = identity === '' ? '' : signup.generatedName(identity.slice(0, identity.lastIndexOf('@')));
    if (generated !== '' && client !== '') {
      const f = this._observe(ctx, 'auth.signup-repeat', 'machine-made account name (' + generated + ')');
      if (f !== null) return f;
    }
    if (domain !== '' && !signup.COMMON.has(domain)) {
      const n = this.signupDomain.distinct(domain, now);
      if (n >= s.perDomain) {
        const f = this._observe(ctx, 'auth.signup-domain-burst', n + ' accounts from the domain ' + domain.slice(0, 64) + ' inside the window');
        if (f !== null) return f;
      }
    }
    const phone = this._phone(obj);
    if (phone !== '') {
      const n = this.signupPhone.distinct(phone, now);
      if (n >= s.perPhone) {
        const f = this._observe(ctx, 'auth.signup-domain-burst', n + ' accounts from the phone prefix ' + phone + ' inside the window');
        if (f !== null) return f;
      }
    }
    return null;
  }

  _countSignup(ctx, obj, identity, idKey, domain, shape, series, password, client, now) {
    const guard = this.guard;
    if (client !== '') {
      this.signupClient.add(client, idKey, true, now);
      if (shape !== '') this.signupShape.add(client + '|' + R.hmac(guard, 'shape\n' + shape), '', true, now);
      if (series !== '') this.signupSeries.add(client + '|' + R.hmac(guard, 'series\n' + series), idKey, true, now);
      if (password !== '') this.signupSeries.add(client + '|p|' + R.hmac(guard, 'password\n' + password), idKey, true, now);
    }
    if (domain !== '') this.signupDomain.add(domain, idKey, true, now);
    const phone = this._phone(obj);
    if (phone !== '') this.signupPhone.add(phone, idKey, true, now);
    const g = this.signupGlobal.add('*', idKey === '' ? client : idKey, true, now);
    if (this.spikeUntil <= now && g.values.size + g.over >= this.s.signup.spike) {
      this.spikeUntil = now + Math.min(this.s.signup.windowMs, 1800000);
      this._later(ctx, 'auth.signup-spike', (g.values.size + g.over) + ' new accounts inside the window: stricter sign-up limits are in force');
    }
  }

  _phone(obj) {
    const keys = Object.keys(obj);
    for (let i = 0; i < keys.length && i < 60; i++) {
      const v = obj[keys[i]];
      if (typeof v === 'string' && PHONE_FIELD.has(authz.fold(keys[i]))) {
        const prefix = signup.phonePrefix(v);
        if (prefix !== '') return prefix;
      }
    }
    return '';
  }

  _signupDone(ctx, status) {
    if (status >= 400 || ctx.authIdentity === undefined) return;
    // A sign-up that worked is what the next request is measured against; the attempt was
    // already counted when the body was read.
  }

  // ---------------------------------------------------------------------------------------
  // Authorization signals
  // ---------------------------------------------------------------------------------------

  _privilege(ctx, obj) {
    const fields = authz.privilegeFields(obj, 4);
    if (fields.length === 0) return null;
    const who = R.identity(this.guard, ctx);
    const self = who !== null && this._targetsSelf(ctx, obj, who);
    const detail = (self ? 'a caller set ' : 'a request body sets ') + fields.join(', ') + (self ? ' on its own account' : '') + ' on ' + R.routeKey(ctx);
    const f = this._observe(ctx, 'auth.privilege-field', detail);
    if (f !== null) return f;
    const tenant = authz.tenantInFields(obj);
    if (tenant !== '' && who !== null && who.tenant !== '' && tenant !== who.tenant.toLowerCase()) {
      return this._observe(ctx, 'auth.tenant-mismatch', 'the body names tenant "' + tenant.slice(0, 40) + '", the caller is signed in to another one');
    }
    return null;
  }

  _targetsSelf(ctx, obj, who) {
    const user = String(who.user).toLowerCase();
    if (user === '') return false;
    if (ctx.pathLower.indexOf('/me') !== -1 || ctx.pathLower.endsWith('/' + user)) return true;
    const keys = Object.keys(obj);
    for (let i = 0; i < keys.length && i < 40; i++) {
      const folded = authz.fold(keys[i]);
      if (folded === 'id' || folded === 'userid' || folded === 'user' || folded === 'accountid') {
        const v = obj[keys[i]];
        if ((typeof v === 'string' || typeof v === 'number') && String(v).toLowerCase() === user) return true;
      }
    }
    return false;
  }

  _authorizationDone(ctx, status) {
    const now = Date.now();
    const denied = status === 401 || status === 403 || status === 404;
    const series = (denied || status < 400) ? authz.numericId(ctx.pathLower, ctx.req.method) : null;
    if (series !== null && ctx.limited) {
      const key = ctx.ipKey + '|' + series.series;
      let walk = this.walks.get(key, now);
      if (walk === null) walk = { last: series.id, run: 1, denied: denied ? 1 : 0, reported: false };
      else if (series.id !== walk.last) {
        const step = Math.abs(series.id - walk.last);
        if (step <= 4) { walk.run++; if (denied) walk.denied++; } else { walk.run = 1; walk.denied = denied ? 1 : 0; }
        walk.last = series.id;
      }
      this.walks.set(key, walk, now + this.s.signIn.windowMs);
      const need = this.s.authorization.walk;
      if (!walk.reported && walk.run >= need && walk.denied * 2 >= walk.run) {
        walk.reported = true;
        this._later(ctx, 'auth.id-enumeration', walk.run + ' neighbouring identifiers on ' + series.series + ', ' + walk.denied + ' of them refused');
      }
    }
    if (status >= 400) return;
    const who = R.identity(this.guard, ctx);
    if (who === null) return;
    if (who.tenant !== '') {
      const tenant = authz.tenantInPath(ctx.pathLower);
      if (tenant !== '' && tenant !== who.tenant.toLowerCase()) {
        this._later(ctx, 'auth.tenant-mismatch', 'the path names tenant "' + tenant.slice(0, 40) + '", the caller is signed in to another one');
        return;
      }
    }
    const user = String(who.user).toLowerCase();
    if (user === '') return;
    const ids = authz.pathIdentifiers(ctx.pathLower);
    for (let i = 0; i < ids.length; i++) {
      if (OWNER_SEGMENT.has(ids[i].parent) && ids[i].value !== user) {
        this._later(ctx, 'auth.foreign-object-id', 'the caller read /' + ids[i].parent + '/<id> that is not their own account id');
        return;
      }
    }
  }

  // ---------------------------------------------------------------------------------------
  // Reporting
  // ---------------------------------------------------------------------------------------

  /** Compare how failed sign-ins are answered on one route: a difference tells accounts apart. */
  _parity(ctx, res, status) {
    const key = R.routeKey(ctx);
    const now = Date.now();
    let seen = this.parity.get(key, now);
    if (seen === null) seen = { statuses: [], lengths: [] };
    if (seen.statuses.indexOf(status) === -1 && seen.statuses.length < 8) seen.statuses.push(status);
    let length = -1;
    try { const cl = res.getHeader('content-length'); if (cl !== undefined) length = Number(cl); } catch (_) { length = -1; }
    const bucket = length < 0 ? -1 : Math.round(length / 16);
    if (bucket >= 0 && seen.lengths.indexOf(bucket) === -1 && seen.lengths.length < 8) seen.lengths.push(bucket);
    this.parity.set(key, seen, now + 3600000);
    if (seen.statuses.length > 1) {
      this._later(ctx, 'auth.signin-response-differs', 'failed sign-ins on ' + key + ' answered ' + seen.statuses.join(' and ') + ': the answer tells an unknown account from a wrong password');
    } else if (seen.lengths.length > 2) {
      this._later(ctx, 'auth.signin-response-differs', 'failed sign-ins on ' + key + ' answered with ' + seen.lengths.length + ' different body lengths');
    }
  }

  /** Report an observation on this request, at most once per client and rule. */
  _observe(ctx, id, detail) {
    const key = ctx.ipKey + '|' + id;
    if (this.reported.get(key, ctx.now) !== null) return null;
    this.reported.set(key, 1, ctx.now + OBSERVE_REPEAT_MS);
    this.counters.observations++;
    return { id, status: 0, strikes: 0, detail };
  }

  /**
   * Something seen while the answer was being written, or after it: there is no finding to
   * return any more, so it is reported on the client's next request.
   */
  _later(ctx, id, detail) {
    const key = ctx.ipKey + '|' + id;
    const now = Date.now();
    if (this.reported.get(key, now) !== null) return;
    this.reported.set(key, 1, now + OBSERVE_REPEAT_MS);
    const list = this.pending.get(ctx.ipKey, now) || [];
    if (list.length >= MAX_PENDING) return;
    list.push({ id, detail });
    this.pending.set(ctx.ipKey, list, now + OBSERVE_REPEAT_MS);
    this.counters.observations++;
  }

  _drain(ctx) {
    const list = this.pending.get(ctx.ipKey, ctx.now);
    if (list === null || list.length === 0) return null;
    const next = list.shift();
    if (list.length === 0) this.pending.delete(ctx.ipKey);
    return { id: next.id, status: 0, strikes: 0, detail: next.detail };
  }

  _carriesSession(ctx) {
    for (const [name, value] of R.cookies(ctx)) {
      if (value.length >= 8 && sessions.isSessionCookie(name)) return true;
    }
    return false;
  }

  // ---------------------------------------------------------------------------------------
  // What the application can call
  // ---------------------------------------------------------------------------------------

  get api() {
    const self = this;
    const guard = this.guard;
    return {
      /** One mailbox written one way: "A.B+tag@Gmail.com" and "ab@gmail.com" are the same identity. */
      normalizeEmail(address) { return signup.normalizeEmail(address); },

      /** Why a mail domain looks like a throwaway one, '' when nothing says it does. */
      disposable(domain) { return signup.disposableReason(String(domain || '').toLowerCase(), self.extraDisposable); },

      /** What a compact token says about itself, with no key and no verification. */
      inspectToken(token) { return typeof token === 'string' ? tokens.inspect(token, self.s.tokens.maxLength) : null; },

      /** A session identifier with 256 bits of entropy, URL-safe. */
      newSessionId() { return require('node:crypto').randomBytes(32).toString('base64url'); },

      /**
       * Tell the firewall how a sign-in ended, for applications that answer 200 either way.
       * @param {object} req the request the attempt arrived on
       * @param {{account?: string, ok?: boolean, password?: string}} outcome
       */
      recordSignIn(req, outcome) {
        const o = outcome || {};
        const ctx = req ? (req[CTX] || (req.raw && req.raw[CTX]) || (req.req && req.req[CTX])) : null;
        if (!ctx) return false;
        const account = o.account === undefined || o.account === null ? '' : String(o.account).trim().toLowerCase().slice(0, 128);
        if (account !== '') ctx.authAccount = R.hmac(guard, 'account\n' + account);
        if (typeof o.password === 'string' && o.password.length !== 0) ctx.authPassword = R.hmac(guard, 'password\n' + o.password);
        if (ctx.authClient === undefined) ctx.authClient = clientOf(guard, ctx);
        if (ctx.authBase === undefined) ctx.authBase = -1;
        ctx.authSignIn = true;
        self._signInDone(ctx, o.ok === true ? 200 : 401);
        ctx.authSignIn = false; // counted once: the done hook must not count it again
        return true;
      },

      /** The application changed somebody's role: raise it as a named alert. */
      roleChanged(req, change) {
        const c = change || {};
        const event = {
          time: new Date().toISOString(),
          account: c.account === undefined ? '' : R.hmac(guard, 'account\n' + String(c.account).toLowerCase()),
          role: c.role === undefined ? '' : String(c.role).slice(0, 64),
          by: c.by === undefined ? '' : R.hmac(guard, 'account\n' + String(c.by).toLowerCase()),
          selfGranted: c.account !== undefined && c.by !== undefined && String(c.account).toLowerCase() === String(c.by).toLowerCase(),
          route: req && req.url ? String(req.url).slice(0, 200) : ''
        };
        guard.emit('auth.role-changed', event);
        return event;
      },

      /** Replace credentials in a URL or log line with their parameter name. */
      scrubLog(text) {
        if (typeof text !== 'string' || text.length === 0) return '';
        return text.replace(/((?:access[_-]?token|id[_-]?token|refresh[_-]?token|token|jwt|api[_-]?key|apikey|secret|password|passwd|pwd|session|sid)=)[^&\s"']{1,4096}/gi, '$1[redacted]')
          .replace(/\beyJ[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{4,4096}\.[A-Za-z0-9_-]{0,4096}/g, '[redacted token]');
      },

      /** What the module has counted since it started. */
      stats() {
        return Object.assign({}, self.counters, {
          signUpSpike: self.spikeUntil > Date.now(),
          watchedClients: self.flags.size,
          keyIdsSeen: Array.from(self.seenKids)
        });
      }
    };
  }
}

module.exports.Auth = Auth;
module.exports.backoffMs = backoffMs;
