'use strict';

/**
 * Credentials that must never travel into a model prompt, out of a model answer, or
 * into a log line. The patterns are shaped so that a match is almost certainly a real
 * credential: a fixed vendor prefix plus the length the vendor issues.
 *
 * Order matters only for overlapping shapes: the longest, most specific pattern runs
 * first so that a provider key is not first eaten by the generic assignment rule.
 */

const SECRETS = [
  ['private-key', /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----[\s\S]{0,6000}?-----END (?:[A-Z]+ )?PRIVATE KEY-----/g],
  ['ssh-key', /\bssh-(?:rsa|ed25519|dss)\s+AAAA[A-Za-z0-9+/]{32,2000}={0,3}/g],
  ['aws-access-key', /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[0-9A-Z]{16}\b/g],
  ['github-token', /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b/g],
  ['gitlab-token', /\bglpat-[A-Za-z0-9_-]{20,64}\b/g],
  ['slack-token', /\bxox[baprs]-[A-Za-z0-9-]{10,200}\b/g],
  ['stripe-key', /\b[sr]k_live_[A-Za-z0-9]{16,200}\b/g],
  ['llm-api-key', /\bsk-(?:proj-|ant-|or-|svcacct-)?[A-Za-z0-9_-]{24,200}\b/g],
  ['anthropic-key', /\bsk-ant-(?:api\d{2}|sid\d{2})-[A-Za-z0-9_-]{24,200}\b/g],
  ['xai-key', /\bxai-[A-Za-z0-9]{32,120}\b/g],
  ['groq-key', /\bgsk_[A-Za-z0-9]{32,120}\b/g],
  ['huggingface-token', /\bhf_[A-Za-z0-9]{30,80}\b/g],
  ['replicate-token', /\br8_[A-Za-z0-9]{30,60}\b/g],
  ['google-api-key', /\bAIza[0-9A-Za-z_-]{35}\b/g],
  ['google-oauth-refresh', /\b1\/\/0[A-Za-z0-9_-]{30,200}\b/g],
  ['npm-token', /\bnpm_[A-Za-z0-9]{36}\b/g],
  ['sendgrid-key', /\bSG\.[\w-]{22}\.[\w-]{43}\b/g],
  ['mailgun-key', /\bkey-[0-9a-f]{32}\b/g],
  ['twilio-key', /\bSK[0-9a-f]{32}\b/g],
  ['databricks-token', /\bdapi[0-9a-f]{32}(?:-\d)?\b/g],
  ['discord-token', /\b[MNO][A-Za-z\d_-]{23,25}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,40}\b/g],
  ['telegram-token', /\b\d{8,10}:AA[A-Za-z0-9_-]{32,40}\b/g],
  ['jwt', /\beyJ[A-Za-z0-9_-]{10,2000}\.eyJ[A-Za-z0-9_-]{10,4000}\.[A-Za-z0-9_-]{10,1000}\b/g],
  ['bearer-token', /\b(Bearer\s+)[A-Za-z0-9._~+/-]{24,2000}=*/g],
  ['url-credentials', /\b([a-z][a-z0-9+.-]{1,15}:\/\/[^\s:@/]{1,64}:)[^\s@/]{3,128}(@)/gi],
  ['aws-secret-key', /\b(aws_secret_access_key|aws_session_token)(\s*[=:]\s*["']?)[A-Za-z0-9/+=]{40,200}/gi],
  ['assigned-secret', /\b((?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|private[_-]?token|password|passwd)\s*[=:]\s*["'])[^"'\s]{12,200}(["'])/gi]
];

const PLACEHOLDER = /^(?:x{3,}|\*{3,}|\.{3,}|<[^>]{1,40}>|\$\{[^}]{1,40}\}|your[-_ ]?(?:api[-_ ]?)?key|redacted|example|changeme|placeholder|dummy|test|sample|todo|null|none|secret)$/i;

/** @returns {boolean} true when the captured value is an obvious stand-in, not a credential. */
function isPlaceholder(value) {
  return PLACEHOLDER.test(value.trim());
}

/**
 * Replace credentials in text with a placeholder.
 * @param {string} text
 * @returns {{text: string, count: number, kinds: string[]}}
 */
function redact(text) {
  if (typeof text !== 'string' || text.length === 0) return { text, count: 0, kinds: [] };
  let out = text;
  let count = 0;
  const kinds = [];
  for (const [kind, re] of SECRETS) {
    re.lastIndex = 0;
    let hit = false;
    out = out.replace(re, (m, a, b, c) => {
      if (kind === 'bearer-token') { hit = true; count++; return a + '[REDACTED]'; }
      if (kind === 'url-credentials') { hit = true; count++; return a + '[REDACTED]' + b; }
      if (kind === 'aws-secret-key') { hit = true; count++; return a + b + '[REDACTED]'; }
      if (kind === 'assigned-secret') {
        const inner = m.slice(a.length, m.length - c.length);
        if (isPlaceholder(inner)) return m;
        hit = true; count++;
        return a + '[REDACTED]' + c;
      }
      hit = true; count++;
      return '[REDACTED ' + kind + ']';
    });
    if (hit) kinds.push(kind);
  }
  return { text: out, count, kinds };
}

/**
 * Locate credentials without rewriting the text.
 * @param {string} text
 * @param {number} [limit] stop after this many findings (default 50)
 * @returns {Array<{kind: string, index: number, length: number}>}
 */
function findSecrets(text, limit) {
  const out = [];
  if (typeof text !== 'string' || text.length === 0) return out;
  const max = limit === undefined ? 50 : limit;
  for (const [kind, re] of SECRETS) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(text)) !== null) {
      if (kind === 'assigned-secret') {
        const inner = m[0].slice(m[1].length, m[0].length - m[2].length);
        if (isPlaceholder(inner)) { if (m[0].length === 0) re.lastIndex++; continue; }
      }
      out.push({ kind, index: m.index, length: m[0].length });
      if (out.length >= max) return out;
      if (m[0].length === 0) re.lastIndex++;
    }
  }
  out.sort((a, b) => a.index - b.index);
  return out;
}

module.exports = { SECRETS, redact, findSecrets, isPlaceholder };
