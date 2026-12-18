'use strict';

/**
 * One shape for every security event the firewall reports, so that two projects that both
 * use ironwall produce records a single parser understands.
 *
 * A record carries no secret: the detail text passes through lib/obs/redact.js, the account
 * is a keyed hash and never the address of a person, and the query string is dropped from
 * the path. What a record does carry is the rule that fired, what was done about it, how
 * sure the firewall was, and the ids that tie it to the request and the incident.
 */

const SCHEMA_VERSION = 1;

const TYPES = ['decision', 'ban', 'unban', 'fault', 'alert', 'auth', 'access', 'heartbeat', 'gap'];
const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
const ACTIONS = ['block', 'guard', 'learn', 'observe'];

// How sure the firewall was, turned into something an alerting system can sort on.
const ACTION_SEVERITY = { block: 'high', guard: 'medium', learn: 'low', observe: 'info' };
const TYPE_SEVERITY = { ban: 'high', unban: 'info', fault: 'medium', heartbeat: 'info', gap: 'medium', auth: 'low', access: 'low' };

const STRING_FIELDS = ['time', 'type', 'severity', 'action', 'signal', 'category', 'service', 'instance', 'correlationId', 'incident', 'detail'];

/** The part of a rule id that names the attack class: "sqli.union-select" -> "sqli". */
function category(signal) {
  const i = signal.indexOf('.');
  return i === -1 ? signal : signal.slice(0, i);
}

function text(value, max) {
  if (value === undefined || value === null) return '';
  const s = String(value);
  return s.length > max ? s.slice(0, max) : s;
}

/**
 * Build a record. Missing parts get their empty value rather than being left out, so that
 * every record has the same keys in the same order whatever produced it.
 * @param {object} fields
 * @returns {object}
 */
function record(fields) {
  const type = TYPES.includes(fields.type) ? fields.type : 'decision';
  const action = ACTIONS.includes(fields.action) ? fields.action : 'observe';
  const signal = text(fields.signal, 80) || type;
  const severity = SEVERITIES.includes(fields.severity)
    ? fields.severity
    : (type === 'decision' ? ACTION_SEVERITY[action] : (TYPE_SEVERITY[type] || 'info'));
  const req = fields.request || {};
  const client = fields.client || {};
  return {
    v: SCHEMA_VERSION,
    time: typeof fields.time === 'string' ? fields.time : new Date(fields.time || Date.now()).toISOString(),
    type,
    severity,
    action,
    signal,
    category: text(fields.category, 40) || category(signal),
    service: text(fields.service, 64),
    instance: text(fields.instance, 24),
    correlationId: text(fields.correlationId, 64),
    incident: text(fields.incident, 32),
    client: {
      ip: text(client.ip, 45),
      key: text(client.key, 64),
      actor: text(client.actor, 32)
    },
    request: {
      method: text(req.method, 12),
      host: text(req.host, 120),
      path: text(req.path, 200),
      route: text(req.route, 120),
      status: Number.isFinite(req.status) ? req.status : 0
    },
    risk: Number.isFinite(fields.risk) ? fields.risk : 0,
    repeats: Number.isFinite(fields.repeats) ? fields.repeats : 0,
    detail: text(fields.detail, 160)
  };
}

/**
 * Every problem with a record, as sentences. Empty means the record follows the schema.
 * Used by the schema test and by anyone who receives records from another service.
 * @returns {string[]}
 */
function problems(rec) {
  const out = [];
  if (rec === null || typeof rec !== 'object' || Array.isArray(rec)) return ['not an object'];
  if (rec.v !== SCHEMA_VERSION) out.push('v must be ' + SCHEMA_VERSION);
  for (const f of STRING_FIELDS) if (typeof rec[f] !== 'string') out.push(f + ' must be a string');
  if (typeof rec.time === 'string' && Number.isNaN(Date.parse(rec.time))) out.push('time must be an ISO timestamp');
  if (!TYPES.includes(rec.type)) out.push('type must be one of ' + TYPES.join(', '));
  if (!SEVERITIES.includes(rec.severity)) out.push('severity must be one of ' + SEVERITIES.join(', '));
  if (!ACTIONS.includes(rec.action)) out.push('action must be one of ' + ACTIONS.join(', '));
  if (rec.signal === '') out.push('signal must name the rule or the event');
  for (const n of ['risk', 'repeats']) if (!Number.isFinite(rec[n])) out.push(n + ' must be a number');
  const c = rec.client;
  if (c === null || typeof c !== 'object') out.push('client must be an object');
  else for (const f of ['ip', 'key', 'actor']) if (typeof c[f] !== 'string') out.push('client.' + f + ' must be a string');
  const r = rec.request;
  if (r === null || typeof r !== 'object') out.push('request must be an object');
  else {
    for (const f of ['method', 'host', 'path', 'route']) if (typeof r[f] !== 'string') out.push('request.' + f + ' must be a string');
    if (!Number.isFinite(r.status)) out.push('request.status must be a number');
  }
  if (typeof rec.detail === 'string' && rec.detail.length > 160) out.push('detail must be at most 160 characters');
  return out;
}

function valid(rec) { return problems(rec).length === 0; }

/** The same schema as JSON Schema, for consumers in other languages. */
function jsonSchema() {
  const str = (maxLength) => ({ type: 'string', maxLength });
  return {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    $id: 'https://ironwall.dev/schema/security-event-v' + SCHEMA_VERSION + '.json',
    title: 'ironwall security event',
    type: 'object',
    additionalProperties: false,
    required: ['v', 'time', 'type', 'severity', 'action', 'signal', 'category', 'service', 'instance', 'correlationId', 'incident', 'client', 'request', 'risk', 'repeats', 'detail'],
    properties: {
      v: { const: SCHEMA_VERSION },
      time: { type: 'string', format: 'date-time' },
      type: { enum: TYPES.slice() },
      severity: { enum: SEVERITIES.slice() },
      action: { enum: ACTIONS.slice() },
      signal: str(80),
      category: str(40),
      service: str(64),
      instance: str(24),
      correlationId: str(64),
      incident: str(32),
      client: {
        type: 'object', additionalProperties: false, required: ['ip', 'key', 'actor'],
        properties: { ip: str(45), key: str(64), actor: str(32) }
      },
      request: {
        type: 'object', additionalProperties: false, required: ['method', 'host', 'path', 'route', 'status'],
        properties: { method: str(12), host: str(120), path: str(200), route: str(120), status: { type: 'integer', minimum: 0, maximum: 599 } }
      },
      risk: { type: 'number', minimum: 0 },
      repeats: { type: 'number', minimum: 0 },
      detail: str(160)
    }
  };
}

module.exports = { SCHEMA_VERSION, TYPES, SEVERITIES, ACTIONS, record, problems, valid, jsonSchema, category };
