'use strict';

/**
 * The rules the runtime guards can raise, as data.
 *
 * `certainty` decides the state a rule starts in (lib/core/policy.js): a value that can only
 * be an attack blocks, a strong signal guards, anything that needs to know the application
 * learns. The runtime guards sit at the sink, where a challenge is no longer possible, so a
 * rule that is not in `block` state is recorded with its name and reason and the operation
 * goes on.
 */

module.exports = [
  // --- SQL, NoSQL, files, commands, outbound: the guards that already existed ---------------
  { id: 'sqli.query', title: 'a request value changed the structure of a SQL query', spec: ['INJ-02', 'RASP-02'], certainty: 'confirmed', category: 'injection', strikes: 5 },
  { id: 'nosql.query', title: 'a request value became a query operator', spec: ['INJ-03', 'RASP-03'], certainty: 'confirmed', category: 'injection', strikes: 5 },
  { id: 'path.traversal', title: 'a request value steers a file path out of its directory', spec: ['INJ-06', 'RASP-04'], certainty: 'confirmed', category: 'injection', strikes: 5 },
  { id: 'path.outside-app-root', title: 'file access outside the folders the application works in', spec: ['RASP-04'], certainty: 'app', weight: 15, category: 'injection' },
  { id: 'cmdi.command', title: 'a request value changed a shell command', spec: ['INJ-05', 'RASP-05'], certainty: 'confirmed', category: 'injection', strikes: 5 },
  { id: 'cmdi.argument', title: 'a request value poses as a command-line option', spec: ['INJ-05', 'RASP-05'], certainty: 'confirmed', category: 'injection', strikes: 5 },
  { id: 'ssrf.private-address', title: 'an outbound request named by the request points inside the network', spec: ['INJ-07', 'RASP-06'], certainty: 'confirmed', category: 'ssrf', strikes: 5 },

  // --- templates, code, deserialization ------------------------------------------------------
  { id: 'template.injection', title: 'a request value became template source', spec: ['INJ-09'], certainty: 'confirmed', category: 'injection', strikes: 10 },
  { id: 'template.request-source', title: 'a template was compiled from text that contains a request value', spec: ['INJ-09'], certainty: 'app', weight: 20, category: 'injection' },
  { id: 'code.request-input', title: 'a request value was handed to eval, Function or vm', spec: ['INJ-11', 'RASP-07'], certainty: 'confirmed', category: 'injection', strikes: 10 },
  { id: 'deser.request-payload', title: 'a deserializer was given a request document that builds code', spec: ['INJ-11'], certainty: 'confirmed', category: 'injection', strikes: 10 },
  { id: 'deser.code-in-document', title: 'a deserialized document builds code', spec: ['INJ-11'], certainty: 'app', weight: 20, category: 'injection' },

  // --- XML, XPath, LDAP ----------------------------------------------------------------------
  { id: 'xml.doctype', title: 'an XML body declares a document type (the way external entities arrive)', spec: ['INJ-08'], certainty: 'strong', weight: 40, category: 'injection', strikes: 2 },
  { id: 'xml.deep-nesting', title: 'an XML body whose shape costs the parser far more than its size', spec: ['INJ-08'], certainty: 'strong', weight: 40, category: 'dos', strikes: 2 },
  { id: 'xpath.built-from-request', title: 'a request value brings XPath syntax into an expression', spec: ['INJ-15'], certainty: 'confirmed', category: 'injection', strikes: 10 },
  { id: 'ldap.filter-built-from-request', title: 'a request value brings LDAP filter syntax into a search', spec: ['INJ-15'], certainty: 'confirmed', category: 'injection', strikes: 10 },
  { id: 'ldap.dn-built-from-request', title: 'a request value brings distinguished-name syntax into a search base', spec: ['INJ-15'], certainty: 'confirmed', category: 'injection', strikes: 10 },

  // --- what the request brings in and what goes back out --------------------------------------
  { id: 'crlf.body-header', title: 'a body value carries a line break followed by an HTTP header name', spec: ['INJ-13', 'INJ-16'], certainty: 'strong', weight: 40, category: 'injection', strikes: 2 },
  { id: 'crlf.response-header', title: 'a response header carries a request value with line breaks or control characters', spec: ['INJ-13'], certainty: 'app', weight: 20, category: 'injection' },
  { id: 'proto.unsafe-key', title: 'a body names constructor or prototype as a field', spec: ['INJ-10'], certainty: 'app', weight: 20, category: 'injection' }
];
