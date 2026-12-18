'use strict';

// Static GraphQL cost limits: depth, aliases, fields, directives, the pagination cost estimate,
// variables, operation selection and persisted queries.

const test = require('node:test');
const assert = require('node:assert/strict');
const { analyze, analyzeOperation } = require('../lib/graphql');
const { budget } = require('./helpers/timing');

const LIMITS = {
  maxDepth: 12, maxAliases: 30, maxFields: 2000, maxDirectives: 50, maxBatch: 10,
  introspection: 'auto', maxCost: 10000, maxTokens: 20000
};
const lim = (over) => (over === undefined ? LIMITS : Object.assign({}, LIMITS, over));
const reason = (query, over) => { const r = analyze(query, lim(over)); return r.ok ? null : r.reason; };
const cost = (query, over) => { const r = analyze(query, lim(over)); assert.equal(r.ok, true, 'expected ' + query + ' to be allowed'); return r.cost; };

test('ordinary queries are allowed', () => {
  const queries = [
    '{ me { id name email } }',
    '{ user(id: 42) { name avatarUrl posts(first: 10) { title body } } }',
    'query Profile($id: ID!) { user(id: $id) { name followers(first: 25) { nodes { name } } } }',
    '{ viewer { organization { repositories { nodes { name owner { login } } } } } }',
    'mutation Create($input: PostInput!) { createPost(input: $input) { id author { name } } }',
    'mutation { login(email: "a@b.c", password: "x") { token user { id } } }',
    'query Feed { feed(first: 20) { items { title author { name avatar { url } } } } }',
    '{ a: user(id: 1) { name } b: user(id: 2) { name } c: user(id: 3) { name } }',
    'query WithFragments { me { ...core friends(first: 5) { ...core } } } fragment core on User { id name email }',
    '{ search(text: "nodes", first: 5) { ... on Post { title } ... on User { name } } }',
    '{ node(id: "abc") { ... on Repository { issues(first: 10) { nodes { title comments(first: 3) { body } } } } } }',
    'query Deep { account(id: 1) { profile { address { city country { code } } } } }',
    '# a comment\n{ me { id } }',
    'query Directives { me { id name @include(if: true) email @skip(if: false) } }',
    '{ me { id } }\n\n'
  ];
  for (const q of queries) assert.equal(reason(q), null, q);
});

test('depth, aliases, fields and directives are bounded', () => {
  assert.equal(reason('{ a { b { c { d { e { f { g } } } } } } }', { maxDepth: 5 }), 'graphql.too-deep');
  assert.equal(reason('{ a { b { c { d { e } } } } }', { maxDepth: 5 }), null, 'exactly at the limit');
  const aliased = '{ ' + Array.from({ length: 8 }, (_, i) => 'a' + i + ': user(id: ' + i + ') { name }').join(' ') + ' }';
  assert.equal(reason(aliased, { maxAliases: 5 }), 'graphql.too-many-aliases');
  assert.equal(reason(aliased, { maxAliases: 30 }), null);
  assert.equal(reason('{ ' + Array.from({ length: 40 }, (_, i) => 'f' + i).join(' ') + ' }', { maxFields: 20 }), 'graphql.too-many-fields');
  assert.equal(reason('{ me { id ' + '@a '.repeat(12) + '} }', { maxDirectives: 5 }), 'graphql.too-many-directives');
  assert.equal(reason('{ me { id @include(if: true) } }', { maxDirectives: 5 }), null);
});

test('a document that cannot be parsed is refused, not guessed at', () => {
  assert.equal(reason('{ a { b { c }'), 'graphql.unbalanced');
  assert.equal(reason('query Broken { a '), 'graphql.unbalanced');
  assert.equal(reason('{ ' + 'a b '.repeat(11000) + ' }', { maxFields: 100000 }), 'graphql.too-many-tokens');
  assert.equal(reason('{ a }', { maxTokens: 2 }), 'graphql.too-many-tokens');
  assert.equal(analyze(undefined, LIMITS).ok, true, 'a missing query is not an error here');
  assert.equal(analyze('', LIMITS).ok, true);
  // thousands of nested selection sets, and a long fragment chain: refused, never a stack overflow
  let nested = 'a';
  for (let i = 0; i < 6000; i++) nested = 'x { ' + nested + ' }';
  assert.equal(reason('{ ' + nested + ' }', { maxDepth: 100000, maxFields: 100000 }), 'graphql.too-deep');
  let chain = '';
  for (let i = 0; i < 2000; i++) chain += ' fragment F' + i + ' on T { ...F' + (i + 1) + ' }';
  assert.equal(reason('{ ...F0 }' + chain, { maxTokens: 100000, maxDepth: 100000 }), 'graphql.too-deep');
});

test('fragment cycles are refused, acyclic fragments are expanded', () => {
  assert.equal(reason('query { ...A } fragment A on Q { ...B } fragment B on Q { ...A }'), 'graphql.fragment-cycle');
  assert.equal(reason('query { ...A } fragment A on Q { ...A }'), 'graphql.fragment-cycle');
  assert.equal(reason('{ me { ...A } } fragment A on U { b { c { d { e { f } } } } }', { maxDepth: 4 }), 'graphql.too-deep', 'depth counts through fragments');
  assert.equal(reason('{ me { ...A } } fragment A on U { id name }', { maxDepth: 4 }), null);
  // a fragment definition is walked once, and its cost is charged at every spread site
  const r = analyze('{ a { ...F } b { ...F } } fragment F on T { x y z }', LIMITS);
  assert.equal(r.fields, 5);
  assert.equal(r.cost, 1 + 3 + 1 + 3);
  assert.equal(reason('{ users(first: 100) { ...F } } fragment F on T { posts(first: 100) { id } }'), 'graphql.too-costly');
});

test('nested pagination is priced, not just counted', () => {
  // cheap to write, a billion resolutions to serve
  assert.equal(reason('{ users(first: 1000) { posts(first: 1000) { comments(first: 1000) { id } } } }'), 'graphql.too-costly');
  assert.equal(reason('{ users(first: 100) { posts(first: 100) { comments(first: 100) { id } } } }'), 'graphql.too-costly');
  assert.equal(reason('{ users(first: 10) { posts(first: 10) { comments(first: 10) { id } } } }'), null, 'the same shape, paged sanely');
  assert.equal(reason('{ users(last: 6000) { id } }'), 'graphql.too-costly');
  assert.equal(reason('{ users(limit: 6000) { id } }'), 'graphql.too-costly');
  assert.equal(reason('{ users(take: 6000) { id } }'), 'graphql.too-costly');
  assert.equal(reason('{ users(first: 5000) { id } }'), null, 'exactly at the limit');
  // depth alone is not cost: a singular chain is cheap
  assert.equal(cost('{ a { b { c { d { e { f { g } } } } } } }'), 7);
  // an unpaginated list costs a default page, multiplied along the path
  assert.equal(cost('{ users { id } }'), 40);
  assert.equal(cost('{ users { id } }', { defaultListSize: 3 }), 6);
  assert.equal(cost('{ user(id: 1) { name } }'), 2, 'an identity lookup resolves once');
  assert.equal(reason('{ users { posts { comments { authors { id } } } } }'), 'graphql.too-costly', 'four unbounded lists');
  assert.equal(reason('{ users { id } }', { maxCost: 10 }), 'graphql.too-costly');
  // a wide selection set is summed, not maximised
  assert.ok(cost('{ users(first: 50) { a b c d e } }') > cost('{ users(first: 50) { a } }'));
  // fragments carry their cost to the spread site
  assert.equal(cost('{ users(first: 10) { ...F } } fragment F on U { posts(first: 10) { id } }'), 10 + 100 + 100);
});

test('list sizes arrive in variables', () => {
  assert.equal(reason('query Q($n: Int!) { users(first: $n) { id } }', { variables: { n: 50000 } }), 'graphql.too-costly');
  assert.equal(reason('query Q($n: Int!) { users(first: $n) { id } }', { variables: { n: 10 } }), null);
  assert.equal(cost('query Q($n: Int!) { users(first: $n) { id } }', { variables: { n: 7 } }), 14);
  assert.equal(cost('query Q($n: Int!) { users(first: $n) { id } }', { variables: { n: '7' } }), 14, 'numeric strings');
  assert.equal(cost('query Q($n: Int!) { users(first: $n) { id } }', { variables: {} }), 40, 'unresolved falls back to a default page');
  // a declared default is used when the client sends no value for it
  assert.equal(reason('query Q($n: Int = 9000) { users(first: $n) { id } }'), 'graphql.too-costly');
  assert.equal(cost('query Q($n: Int = 4) { users(first: $n) { id } }'), 8);
  assert.equal(cost('query Q($n: Int = 4) { users(first: $n) { id } }', { variables: { n: 2 } }), 4, 'the sent value wins');
  // variables are also a payload of their own
  const big = { blob: 'x'.repeat(70000) };
  assert.equal(reason('{ me { id } }', { variables: big }), 'graphql.variables-too-large');
  assert.equal(reason('{ me { id } }', { variables: { blob: 'x'.repeat(70000) }, maxVariableBytes: 200000 }), null);
  let deep = { x: 1 };
  for (let i = 0; i < 40; i++) deep = { child: deep };
  assert.equal(reason('{ me { id } }', { variables: deep }), 'graphql.variables-too-large');
  assert.equal(reason('{ me { id } }', { variables: { a: { b: { c: { d: 1 } } } } }), null);
  assert.equal(reason('{ me { id } }', { variables: JSON.stringify({ n: 1 }) }), null, 'variables sent as a JSON string');
  assert.equal(reason('{ me { id } }', { variables: '{"blob":"' + 'x'.repeat(70000) + '"}' }), 'graphql.variables-too-large');
  assert.equal(reason('{ me { id } }', { variables: 'not json' }), null);
});

test('one operation is chosen out of a document, or the request is ambiguous', () => {
  const doc = 'query Cheap { me { id } } query Costly { users(first: 9000) { id } }';
  assert.equal(reason(doc, { operationName: 'Cheap' }), null);
  assert.equal(reason(doc, { operationName: 'Costly' }), 'graphql.too-costly');
  assert.equal(reason(doc), 'graphql.ambiguous-operation');
  assert.equal(reason('query Cheap { me { id } }'), null, 'a single named operation needs no name');
  assert.equal(reason('{ me { id } }\nfragment F on U { id }'), null, 'fragments are not operations');
  assert.equal(reason('query A { me { id } } mutation B { signOut { ok } }', { operationName: 'B' }), null);
  // an operationName nobody matches: every operation is weighed, conservatively
  assert.equal(reason(doc, { operationName: 'Missing' }), 'graphql.too-costly');
  assert.equal(analyze(doc, lim({ operationName: 'Cheap' })).fields, 2, 'only the chosen operation is counted');
});

test('introspection follows the environment when it is set to auto', () => {
  const was = process.env.NODE_ENV;
  const q = '{ __schema { types { name fields { name } } } }';
  try {
    process.env.NODE_ENV = 'development';
    assert.equal(reason(q, { introspection: 'auto' }), null, 'tooling works in development');
    process.env.NODE_ENV = 'production';
    assert.equal(reason(q, { introspection: 'auto' }), 'graphql.introspection', 'the schema is not public in production');
    assert.equal(reason('{ __type(name: "User") { fields { name } } }', { introspection: 'auto' }), 'graphql.introspection');
    assert.equal(reason(q, { introspection: true }), null, 'an explicit yes still wins');
    process.env.NODE_ENV = 'development';
    assert.equal(reason(q, { introspection: false }), 'graphql.introspection', 'an explicit no still wins');
    assert.equal(reason('{ me { id __typename } }', { introspection: false }), null, '__typename is not introspection');
    assert.equal(reason('{ s: __schema { types { name } } }', { introspection: false }), 'graphql.introspection', 'aliased introspection');
  } finally {
    if (was === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = was;
  }
});

test('a whole request body is analysed in one call', () => {
  const r = analyzeOperation({ query: 'query Q($n: Int!) { users(first: $n) { id } }', variables: { n: 9000 } }, LIMITS);
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'graphql.too-costly');
  const ok = analyzeOperation({ query: '{ me { id } }' }, LIMITS);
  assert.equal(ok.ok, true);
  assert.equal(ok.persisted, false);
  // operationName comes from the body
  const doc = 'query Cheap { me { id } } query Costly { users(first: 9000) { id } }';
  assert.equal(analyzeOperation({ query: doc, operationName: 'Cheap' }, LIMITS).ok, true);
  assert.equal(analyzeOperation({ query: doc }, LIMITS).reason, 'graphql.ambiguous-operation');
  // variables travel with the body
  assert.equal(analyzeOperation({ query: '{ me { id } }', variables: { blob: 'x'.repeat(70000) } }, LIMITS).reason, 'graphql.variables-too-large');
  // anything that is not a request body is simply not GraphQL
  assert.equal(analyzeOperation(null, LIMITS).ok, true);
  assert.equal(analyzeOperation('{ me { id } }', LIMITS).ok, true);
});

test('persisted queries', () => {
  const apq = { extensions: { persistedQuery: { version: 1, sha256Hash: 'a'.repeat(64) } } };
  // a hash-only request carries no document: it must not be scored as an empty query
  const r = analyzeOperation(apq, LIMITS);
  assert.equal(r.ok, true);
  assert.equal(r.persisted, true);
  assert.equal(r.fields, 0);
  assert.equal(analyzeOperation(Object.assign({ query: '{ me { id } }' }, apq), LIMITS).persisted, true, 'the registering request carries both');
  // a server that only serves registered documents
  const only = lim({ persistedOnly: true });
  assert.equal(analyzeOperation(apq, only).ok, true);
  assert.equal(analyzeOperation({ query: '{ me { id } }' }, only).reason, 'graphql.persisted-only');
  assert.equal(analyzeOperation({}, only).reason, 'graphql.persisted-only');
  assert.equal(analyzeOperation({ documentId: 'abc123' }, only).ok, true, 'relay persisted ids');
  assert.equal(analyzeOperation({ id: 'abc123' }, only).ok, true);
  assert.equal(analyzeOperation({ extensions: { persistedQuery: {} } }, only).reason, 'graphql.persisted-only', 'an empty hash is no hash');
  // variables still count on a hash-only request
  assert.equal(analyzeOperation(Object.assign({ variables: { blob: 'x'.repeat(70000) } }, apq), LIMITS).reason, 'graphql.variables-too-large');
});

test('a hostile document is analysed in a few milliseconds', () => {
  // ~20 000 tokens: deep nesting, aliases, repeated fragment spreads and arguments
  let inner = '{ id name email createdAt }';
  for (let i = 0; i < 40; i++) inner = '{ f' + i + '(first: 2, after: "c") { ...F ' + inner.slice(1, -1) + ' } }';
  const doc = 'query Hostile ' + inner + ' ' +
    Array.from({ length: 60 }, (_, i) => 'fragment F' + i + ' on T { ' + Array.from({ length: 20 }, (_, j) => 'a' + j + ': field' + j + '(id: ' + j + ') { x y } ').join('') + ' }').join(' ') +
    ' fragment F on T { ' + Array.from({ length: 60 }, (_, i) => '...F' + i).join(' ') + ' }';
  const wide = lim({ maxTokens: 20000, maxFields: 1000000, maxDepth: 1000, maxAliases: 1000000, maxDirectives: 100000, maxCost: Infinity });
  const t0 = process.hrtime.bigint();
  const r = analyze(doc, wide);
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.ok(r.fields > 3000, 'the whole document was walked, not skipped: ' + r.fields);
  assert.ok(ms < budget(50), 'analysed in ' + ms.toFixed(2) + 'ms');
  // repeated: no quadratic surprise from fragment expansion
  const t1 = process.hrtime.bigint();
  for (let i = 0; i < 20; i++) analyze(doc, wide);
  const each = Number(process.hrtime.bigint() - t1) / 1e6 / 20;
  assert.ok(each < budget(50), 'analysed in ' + each.toFixed(2) + 'ms each');
  // the same document, now against the shipped limits
  assert.equal(analyze(doc, LIMITS).ok, false);
});
