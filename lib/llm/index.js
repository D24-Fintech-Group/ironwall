'use strict';

/**
 * Everything an application that calls a language model needs from ironwall.
 *
 *   input     scanInput, sanitizeInput            what the user sends
 *   context   scanDocument, fence, safeContext    what retrieval, tools and the web send
 *   output    scanOutput, sanitizeOutput          what the model answers
 *   stream    StreamGuard, guardStream            the same, token by token
 *   actions   toolFirewall                        what the model asks the application to do
 *   cost      estimateTokens, costOf, CostBudget  what a run is allowed to spend
 *
 * The heavy modules (output, stream, tools, tokens) load on first use, so an application
 * that only scans input pays for nothing else.
 */

const signals = require('./signals');
const sanitize = require('./sanitize');
const secrets = require('./secrets');
const { Conversations } = require('./conversation');

const cache = new Map();
function lazy(name, path, key) {
  Object.defineProperty(module.exports, name, {
    enumerable: true,
    configurable: true,
    get() {
      let mod = cache.get(path);
      if (mod === undefined) { mod = require(path); cache.set(path, mod); }
      const value = mod[key === undefined ? name : key];
      Object.defineProperty(module.exports, name, { value, enumerable: true, configurable: true, writable: true });
      return value;
    }
  });
}

module.exports = {
  // input
  scanInput: signals.scanInput,
  SIGNALS: signals.SIGNALS,
  decodeCandidates: signals.decodeCandidates,
  // context
  sanitizeInput: sanitize.sanitizeInput,
  fence: sanitize.fence,
  scanDocument: sanitize.scanDocument,
  safeContext: sanitize.safeContext,
  // secrets
  redact: secrets.redact,
  findSecrets: secrets.findSecrets,
  SECRETS: secrets.SECRETS,
  // conversation
  Conversations
};

lazy('scanOutput', './output');
lazy('sanitizeOutput', './output');
lazy('StreamGuard', './stream');
lazy('guardStream', './stream');
lazy('guardAsyncIterable', './stream');
lazy('guardResponse', './stream');
lazy('toolFirewall', './tools');
lazy('estimateTokens', './tokens');
lazy('costOf', './tokens');
lazy('resolveModel', './tokens');
lazy('guardRequest', './tokens');
lazy('MODEL_PRICES', './tokens');
lazy('PRICES_AS_OF', './tokens');
lazy('CostBudget', './tokens');
