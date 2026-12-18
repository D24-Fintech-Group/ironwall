'use strict';

/**
 * GraphQL that nobody declared.
 *
 * The built-in limits (lib/graphql.js) run on the paths the configuration names, by default
 * /graphql and /api/graphql. Real deployments mount the same schema on /api/gql, /v2/graph,
 * /query or behind a gateway prefix, and a schema with no limits is a denial-of-service
 * endpoint and a map of the database. Here a GraphQL request is recognised by the shape of
 * its body on any path, the endpoint is remembered, and the same limits apply to it.
 */

const graphql = require('../graphql');

/** Limits for an endpoint the configuration never mentioned. */
const FALLBACK = {
  maxDepth: 12, maxAliases: 30, maxFields: 2000, maxDirectives: 50, maxBatch: 10, maxCost: 10000,
  maxTokens: 20000, defaultListSize: 20, introspection: 'auto', maxVariableBytes: 65536, maxVariableDepth: 16
};

/** Paths that serve a GraphQL playground rather than the schema itself. */
const PLAYGROUND = /(?:^|\/)(?:graphiql|playground|altair|voyager|graphql-playground|__graphql|sandbox)(?:\/|$)/;

/** Reasons the built-in analyser already enforces on declared endpoints. */
const LIMIT_REASONS = new Set([
  'graphql.too-deep', 'graphql.too-many-aliases', 'graphql.too-many-fields', 'graphql.too-many-directives',
  'graphql.too-costly', 'graphql.too-many-tokens', 'graphql.fragment-cycle', 'graphql.variables-too-large',
  'graphql.ambiguous-operation', 'graphql.unbalanced', 'graphql.persisted-only'
]);

/**
 * The limits to hold a GraphQL request to: what the configuration says, with the extra caps
 * the module adds on top.
 * @param {object|null} cfgGraphql cfg.graphql, or null when GraphQL was switched off
 * @param {object} settings module settings
 */
function limits(cfgGraphql, settings) {
  const base = cfgGraphql === null ? FALLBACK : cfgGraphql;
  return {
    maxDepth: base.maxDepth, maxAliases: base.maxAliases, maxFields: base.maxFields,
    maxDirectives: base.maxDirectives, maxBatch: base.maxBatch, maxCost: base.maxCost,
    maxTokens: base.maxTokens, defaultListSize: base.defaultListSize, introspection: base.introspection,
    maxVariableBytes: base.maxVariableBytes, maxVariableDepth: base.maxVariableDepth,
    maxListSize: settings.graphqlMaxListSize
  };
}

/**
 * Analyse a GraphQL body: one operation or a batch of them.
 * @param {*} data parsed body
 * @param {object} lim limits from limits()
 * @returns {{reason: string, items: number, detail: string}|{reason: '', items: number, cost: number, listSize: number}}
 */
function inspect(data, lim) {
  if (Array.isArray(data)) {
    if (data.length > lim.maxBatch) {
      return { reason: 'graphql.batch-too-large', items: data.length, detail: data.length + ' operations in one request, the limit is ' + lim.maxBatch };
    }
    let cost = 0;
    let listSize = 0;
    for (let i = 0; i < data.length; i++) {
      const r = graphql.analyzeOperation(data[i], lim);
      if (!r.ok) return { reason: r.reason, items: data.length, detail: 'operation ' + (i + 1) + ' of ' + data.length };
      cost += r.cost;
      if (r.listSize > listSize) listSize = r.listSize;
    }
    return { reason: '', items: data.length, cost, listSize };
  }
  const r = graphql.analyzeOperation(data, lim);
  if (!r.ok) return { reason: r.reason, items: 1, detail: '' };
  return { reason: '', items: 1, cost: r.cost, listSize: r.listSize };
}

/** The GraphQL request carried in a query string, or null. */
function fromQuery(query) {
  if (query === null) return null;
  const q = query.query;
  if (typeof q !== 'string' || q.length === 0) return null;
  const op = { query: q };
  if (typeof query.variables === 'string') op.variables = query.variables;
  if (typeof query.operationName === 'string') op.operationName = query.operationName;
  if (typeof query.extensions === 'string') {
    try { op.extensions = JSON.parse(query.extensions); } catch (_) { /* not a persisted query */ }
  }
  return graphql.looksGraphql(op) ? op : null;
}

module.exports = { limits, inspect, fromQuery, PLAYGROUND, LIMIT_REASONS, FALLBACK, looksGraphql: graphql.looksGraphql };
