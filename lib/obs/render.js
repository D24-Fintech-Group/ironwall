'use strict';

/**
 * The metrics snapshot in the two shapes a monitoring system asks for: JSON, and the
 * Prometheus text exposition format. No dependency: the format is a few lines of text,
 * and a scraper is happy with exactly that.
 *
 * Label values are reduced to characters a label may hold and cut short, so that a rule id
 * or a service name read from configuration cannot break the output or inject a line.
 */

const LABEL_BAD = /[^A-Za-z0-9_.:\/-]/g;

function label(value) {
  return String(value === undefined || value === null ? '' : value).replace(LABEL_BAD, '_').slice(0, 64);
}

function num(value) {
  if (!Number.isFinite(value)) return '0';
  return Number.isInteger(value) ? String(value) : String(Math.round(value * 1000) / 1000);
}

function metric(out, name, help, type, lines) {
  if (lines.length === 0) return;
  out.push('# HELP ' + name + ' ' + help);
  out.push('# TYPE ' + name + ' ' + type);
  for (const l of lines) out.push(l);
}

function histogram(out, name, help, h) {
  const lines = [];
  for (const b of h.buckets) lines.push(name + '_bucket{le="' + (b.le === Infinity ? '+Inf' : num(b.le)) + '"} ' + num(b.count));
  lines.push(name + '_sum ' + num(h.sum));
  lines.push(name + '_count ' + num(h.count));
  metric(out, name, help, 'histogram', lines);
}

/**
 * @param {object} s a snapshot from the obs module
 * @returns {string} Prometheus text, ending in a newline
 */
function prometheus(s) {
  const out = [];
  const common = '{service="' + label(s.service) + '",instance="' + label(s.instance) + '"}';
  metric(out, 'ironwall_up', 'the firewall is running and reporting', 'gauge', ['ironwall_up' + common + ' 1']);
  metric(out, 'ironwall_uptime_seconds', 'seconds since the firewall was created', 'gauge', ['ironwall_uptime_seconds ' + num(Math.floor(s.uptimeMs / 1000))]);
  metric(out, 'ironwall_requests_total', 'requests the firewall inspected', 'counter', ['ironwall_requests_total ' + num(s.requests)]);
  metric(out, 'ironwall_responses_total', 'responses by status class', 'counter',
    Object.keys(s.status).map((k) => 'ironwall_responses_total{class="' + label(k) + '"} ' + num(s.status[k])));
  metric(out, 'ironwall_decisions_total', 'decisions by what was done about them', 'counter', [
    'ironwall_decisions_total{action="block"} ' + num(s.blocked),
    'ironwall_decisions_total{action="guard"} ' + num(s.guarded),
    'ironwall_decisions_total{action="learn"} ' + num(s.learned)
  ]);
  metric(out, 'ironwall_bans_total', 'sources banned', 'counter', ['ironwall_bans_total ' + num(s.bans)]);
  metric(out, 'ironwall_faults_total', 'internal errors inside a check', 'counter', ['ironwall_faults_total ' + num(s.faults)]);
  metric(out, 'ironwall_block_rate', 'share of inspected requests that were refused', 'gauge', ['ironwall_block_rate ' + num(s.blockRate)]);

  const ruleLines = [];
  for (const r of s.byRule) {
    const l = '{rule="' + label(r.rule) + '"';
    if (r.block) ruleLines.push('ironwall_rule_findings_total' + l + ',action="block"} ' + num(r.block));
    if (r.guard) ruleLines.push('ironwall_rule_findings_total' + l + ',action="guard"} ' + num(r.guard));
    if (r.learn) ruleLines.push('ironwall_rule_findings_total' + l + ',action="learn"} ' + num(r.learn));
  }
  metric(out, 'ironwall_rule_findings_total', 'findings per rule and state', 'counter', ruleLines);

  metric(out, 'ironwall_events_total', 'security events by what happened to them', 'counter', [
    'ironwall_events_total{outcome="reported"} ' + num(s.events.reported),
    'ironwall_events_total{outcome="stored"} ' + num(s.events.stored),
    'ironwall_events_total{outcome="deduped"} ' + num(s.events.deduped),
    'ironwall_events_total{outcome="sampled_out"} ' + num(s.events.sampledOut),
    'ironwall_events_total{outcome="dropped"} ' + num(s.events.dropped)
  ]);

  histogram(out, 'ironwall_inspection_head_microseconds', 'microseconds spent inspecting a request before its body', s.latency.headMicros);
  histogram(out, 'ironwall_inspection_body_microseconds', 'microseconds spent inspecting a request including its body', s.latency.bodyMicros);
  histogram(out, 'ironwall_request_duration_milliseconds', 'milliseconds from inspection to the end of the response', s.latency.requestMillis);

  const ttb = [];
  for (const t of s.timeToBlockMs) {
    ttb.push('ironwall_time_to_block_milliseconds{category="' + label(t.category) + '",quantile="0.5"} ' + num(t.p50));
    ttb.push('ironwall_time_to_block_milliseconds{category="' + label(t.category) + '",quantile="0.95"} ' + num(t.p95));
    ttb.push('ironwall_time_to_block_milliseconds_count{category="' + label(t.category) + '"} ' + num(t.count));
  }
  metric(out, 'ironwall_time_to_block_milliseconds', 'from the first finding against a source to the block, per attack category', 'summary', ttb);

  metric(out, 'ironwall_guard_recovery_rate', 'share of guarded clients that came back and were served', 'gauge', ['ironwall_guard_recovery_rate ' + num(s.falsePositive.recoveryRate)]);

  if (s.alerts) {
    metric(out, 'ironwall_alerts_firing', 'alerts that are firing now', 'gauge', ['ironwall_alerts_firing ' + num(s.alerts.firing)]);
    metric(out, 'ironwall_alerts_total', 'alerts since start', 'counter', ['ironwall_alerts_total{state="fired"} ' + num(s.alerts.fired), 'ironwall_alerts_total{state="resolved"} ' + num(s.alerts.resolved)]);
  }
  if (s.audit) {
    metric(out, 'ironwall_audit_records_total', 'records written to the tamper-evident log', 'counter', ['ironwall_audit_records_total ' + num(s.audit.records)]);
  }
  if (s.incidents) {
    metric(out, 'ironwall_incident_clients', 'clients with a decision timeline in memory', 'gauge', ['ironwall_incident_clients ' + num(s.incidents.clients)]);
  }
  return out.join('\n') + '\n';
}

/** The snapshot as it is; `format` decides between the two renderings. */
function render(snapshot, format) {
  if (format === 'prometheus' || format === 'text') return prometheus(snapshot);
  if (format === 'json') return JSON.stringify(snapshot, null, 2);
  return snapshot;
}

module.exports = { prometheus, render, label };
