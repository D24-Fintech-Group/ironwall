'use strict';

/**
 * Build inputs designed to make a backtracking regular expression work as hard as possible:
 * long runs of each literal the rule keys on, alone and interleaved with the characters
 * that typically separate tokens in a payload.
 * @returns {Array<[string, string]>} [label, input]
 */
function adversarialInputs(rule, size) {
  const out = [];
  const rep = (unit) => unit.repeat(Math.max(1, Math.ceil(size / unit.length))).slice(0, size);
  const add = (label, unit) => { if (unit.length) out.push([label, rep(unit)]); };
  const lits = (rule.lits || []).slice(0, 12);
  const ands = (rule.and || []).slice(0, 12);
  const glue = ['', ' ', 'a', "'", '"', '(', ')', ';', '=', '/', '.', '-', '{', '<', '\n', ' a ', ' 1 ', "' ", ' or ', ' and ', ',', '`', '$', '%', '*', '\\'];
  for (const lit of lits) {
    for (const g of glue) add(JSON.stringify(lit) + '+' + JSON.stringify(g), lit + g);
    for (const a of ands.slice(0, 6)) {
      add(JSON.stringify(lit) + '+' + JSON.stringify(a), lit + a);
      add(JSON.stringify(lit) + '+sp+' + JSON.stringify(a), lit + ' ' + a + ' ');
      add(JSON.stringify(a) + '+' + JSON.stringify(lit), a + lit);
    }
  }
  const generic = [
    'a', ' ', "'", '"', '`', '(', ')', '((', '{', '}', '{{', '${', '<', '>', '<a ', '<a x=', ';', '|', '&', '=', '/', '\\', '.', '..', '../', '-', '--', '#', '*', '/*', '%', '@',
    "' or ", "' or '", "' or 1", ' or 1=', 'select ', 'select a,', 'select a from ', 'union ', 'union select ', 'case when ', 'case when a then ',
    '; select ', '; cat ', '; ', '| ', '&& ', '$(', '${${', '<%', '{%', '{{a', '#{', 'on', 'onerror', ' onerror', 'javascript', 'java script', 'data:', 'http://', 'http://a@', 'http://a\\',
    '1,', 'a,', 'a.', 'a b ', 'a=a ', '0x', '0x41', '\u00e9', 'x\t', 'x\n', 'x\r\n', '%41', '&amp;', '&#x41;', '\\u0041', 'a"b', "a'b", '[', ']', '[[', '[$', ':', '::', ':-', 'a:', '!!', '?', '??', '/??/', '~', '^', '+', '+ ', ' + '
  ];
  for (const g of generic) add('generic ' + JSON.stringify(g), g);
  // floods of the characters that whitespace quantifiers run over
  for (const ws of ['\n', '\r', '\r\n', '\t', ' ', ' \n', '\n ', '\t\n', '\0', '\u00a0']) {
    add('flood ' + JSON.stringify(ws), ws);
    for (const lit of lits.slice(0, 6)) {
      out.push(['lit + flood ' + JSON.stringify(lit) + JSON.stringify(ws), lit + rep(ws)]);
      out.push(['flood + lit ' + JSON.stringify(ws) + JSON.stringify(lit), rep(ws) + lit]);
      add('lit + short flood ' + JSON.stringify(lit) + JSON.stringify(ws), lit + ws.repeat(40));
    }
    for (const sep of [';', '|', '&', '$(', '`', '${', '<', '=', ':', ',']) {
      out.push(['sep + flood ' + JSON.stringify(sep) + JSON.stringify(ws), sep + rep(ws)]);
      add('sep + short flood ' + JSON.stringify(sep) + JSON.stringify(ws), sep + ws.repeat(30));
    }
  }
  // a valid-looking prefix followed by something that forces the engine to give up late
  for (const lit of lits.slice(0, 4)) add('lit then filler ' + JSON.stringify(lit), lit + 'a'.repeat(200) + ' ');
  return out;
}

module.exports = { adversarialInputs };
