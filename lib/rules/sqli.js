'use strict';

/**
 * SQL and NoSQL injection signatures.
 *
 * All patterns run on the normalised value: lower-case, fully decoded, runs of
 * whitespace collapsed to one space. SQL rules additionally run on a copy with
 * block comments removed, so "union" + "select" split by a comment still matches.
 *
 * Scores: 5 = unambiguous attack syntax. 4 = attack syntax that is rare in
 * ordinary text (blocks on its own in strict mode). 3 or less = needs a second
 * signal in the same value before anything is blocked.
 */

const { LOC } = require('../loc');

const Q = ["'", '"', '`'];
const CMP = "(?:=|<=>|<>|!=|[<>]|like\\s?['\"%(]|rlike\\s?['\"]|regexp\\s?['\"]|is\\s(?:not\\s)?(?:null|true|false|unknown)\\b|in\\s?\\(|not\\s(?:in|like|between|regexp)\\b|between\\s?['\"\\d(])";
const GLUE = "\\s?\\)*\\s?(?:or|and|xor|\\|\\||&&)\\s?\\(*\\s?(?:not\\s)?";
const IDENT = '[\\w.`"\\[\\]]{1,64}';
const SQL_FUNC = 'substr(?:ing)?|mid|left|right|ascii|ord|chr|char(?:_length)?|length|len|count|sleep|benchmark|pg_sleep|if(?:null)?|isnull|nullif|coalesce|cast|convert|concat(?:_ws)?|group_concat|database|version|(?:current_|session_|system_)?user|schema|extractvalue|updatexml|hex|unhex|lower|upper|instr|locate|position|strcmp|load_file|greatest|least|json_extract|rand|floor|md5|sha1|to_char|dbms_\\w{1,30}\\.\\w{1,40}|utl_\\w{1,30}\\.\\w{1,40}|xp_\\w{1,40}';
// Type names a PostgreSQL cast can end in. "dec" is left out: it is also a run of hex digits, and "::dec" occurs in IPv6 addresses.
const PG_TYPE = '(?:int[248]?|integer|bigint|smallint|numeric|decimal|real|float[48]?|double\\sprecision|bool(?:ean)?|text|varchar|bpchar|char|name|bytea|date|time(?:stamp(?:tz)?)?|interval|uuid|inet|cidr|xml|jsonb?|oid|reg(?:class|proc|procedure|type|role|namespace|oper|config)|money|tid|xid|macaddr|tsvector|tsquery)';
// Values the session exposes about itself. Bare, each of them is also an ordinary word in an API ("assignee=current_user").
const PG_ENV = '(?:version\\s?\\(\\s?\\)|current_user|session_user|current_role|current_catalog|current_schema)';
// A value that has already left the place the query gave it: a number, or a closed quote, then the separator.
const NUM_BREAK = '^\\s?-?\\d{1,16}\\s?\\)*\\s?;\\s?';
const QUOTE_BREAK = '[\'"`]\\s?\\)*\\s?;\\s?';
const TAIL = '\\s?(?:;|--|#|\\/\\*|$)';
// After a quote break the rest of the original query still follows, so the statement has to be closed or commented out.
const CUT = '\\s?(?:;|--|#|\\/\\*)';
const NAME = '"?[a-z_][\\w.]{0,62}"?';
const STACK_VERBS = ['drop', 'truncate', 'alter', 'create', 'rename', 'insert', 'update', 'delete', 'select', 'exec', 'declare', 'shutdown', 'set @', 'waitfor', 'call', 'backup', 'restore', 'load data', 'attach', 'vacuum', 'copy', 'pragma', 'handler', 'begin', 'merge', 'replace', 'grant', 'revoke'];

module.exports = [
  // ---- structural: UNION, tautologies, quote break-out ------------------------------------
  { id: 'sqli.union-select', s: 5, l: 1, lits: ['union'],
    d: 'UNION SELECT',
    // "union select" must continue like a column list, so that prose ("the union select committee") does not match.
    re: /\bunion\b[\s(]{0,8}(?:all\b[\s(]{0,8}|distinct\b[\s(]{0,8})?select\b[\s(]{0,8}(?:\*|-?\d|null\b|@@|['"`(]|case\b|top\s\d|distinct\b|all\b|0x|[\w.`"\[\]]{1,64}\s?(?:,|\(|\sfrom\b|--|#|\/\*))/ },

  { id: 'sqli.quote-bool', s: 5, l: 1, lits: Q, and: ['or', 'and', 'xor', '||', '&&'],
    d: 'quote break-out followed by a boolean condition',
    re: new RegExp("['\"`]" + GLUE + "(?:['\"`][^'\"`]{0,64}['\"`]\\s?\\)*\\s?" + CMP +
      '|\\d{1,16}(?:\\.\\d{1,8})?\\s?\\)*\\s?' + CMP +
      "|['\"`]{2}\\s?=|exists\\s?\\(|\\(?\\s?select\\b" +
      "|[a-z_@$][\\w.@$]{0,63}\\s?(?:is\\s(?:not\\s)?null\\b|like\\s?['\"%]|in\\s?\\(\\s?(?:select\\b|['\"\\d])|between\\s?['\"\\d]|regexp\\s?['\"]|rlike\\s?['\"]))") },

  // A function directly after the boolean operator. Without a space before the parenthesis this is not prose;
  // with a space, the result must also be compared to something ("... and left (quickly)" is English).
  { id: 'sqli.quote-bool-func', s: 5, l: 1, lits: Q, and: ['('],
    d: 'quote break-out followed by a boolean condition on a function call',
    re: new RegExp("['\"`]" + GLUE + '(?:' + SQL_FUNC + ')(?:\\(|\\s\\([^()]{0,80}\\)\\s?' + CMP + ')') },

  { id: 'sqli.quote-bool-ident', s: 3, l: 1, lits: Q, and: ['or', 'and', 'xor', '||', '&&'],
    d: 'quote break-out followed by a column comparison',
    re: new RegExp("['\"`]" + GLUE + '[a-z_@$][\\w.@$]{0,63}\\s?(?:=|<>|!=|[<>]|like\\b|is\\b|in\\b)') },

  { id: 'sqli.quote-bool-const', s: 5, l: 1, lits: Q, and: ['or', 'and', 'xor', '||', '&&'],
    d: 'quote break-out, constant condition, comment',
    re: new RegExp("['\"`]" + GLUE + '(?:true|false|null|\\d{1,16})\\b\\s?\\)*\\s?(?:--|#|/\\*|;)') },

  { id: 'sqli.quote-bool-const-end', s: 3, l: 1, lits: Q, and: ['or', 'and', 'xor', '||', '&&'],
    d: 'quote break-out and constant condition at end of value',
    re: new RegExp("['\"`]" + GLUE + '(?:true|false|null|\\d{1,16})\\b\\s?\\)*$') },

  { id: 'sqli.tautology', s: 5, l: 1, lits: ['=', ' like '], and: ['or', 'and', 'xor', '||', '&&'],
    d: 'always-true comparison',
    re: /(?:\b(?:or|and|xor)\b|\|\||&&)\s?\(*\s?(['"`]?)([\w.]{1,32})\1\s?\)*\s?(?:=|<=>|like)\s?\(*\s?\1\2\1(?![\w.])/ },

  { id: 'sqli.num-compare', s: 3, l: 1, lits: ['=', '<', '>', 'between'], and: ['or', 'and', 'xor', '||', '&&'],
    d: 'boolean probe with numeric comparison',
    // "1||2>1", "1 or(2)>1" and "1 or 2 between 1 and 3" reach the same sink as "1 or 2>1".
    // A symbolic operator needs no separator at all, a parenthesis separates a keyword from its
    // operand as well as a space does, and MySQL reads "1or" as two tokens.
    re: /(?:(?:^|[\s'"`)\d])(?:or|and|xor)[\s(]|\|\||&&)\s?\(*\s?['"`]?\d{1,16}['"`]?\s?\)*\s?(?:=|<>|!=|<=?|>=?|\sbetween\s)\s?['"`]?\d{1,16}\b/ },

  { id: 'sqli.quote-having', s: 5, l: 1, lits: ['having'],
    d: 'quote break-out followed by HAVING',
    re: /['"`)]\s?having\s['"`]?\w{1,32}['"`]?\s?(?:=|<|>|like\b)/ },

  { id: 'sqli.comment-end', s: 2, l: 1, lits: ['--', '#', '/*'],
    d: 'value ends with a SQL comment marker',
    re: /\S\s?(?:--|#|\/\*)\s?-?\s?$/ },

  { id: 'sqli.empty-string-taut', s: 5, l: 1, lits: Q, and: ['or', 'and', 'xor', '||', '&&'],
    d: "empty-string tautology such as ' or ''='",
    re: /['"`]\s?(?:or|and|\|\||&&)\s?(['"`])\1\s?(?:=|like)\s?\1/ },

  { id: 'sqli.auth-bypass-op', s: 5, l: 1, lits: Q,
    d: 'implicit-conversion login bypass',
    re: /^\s?['"]\s?(?:[-+*^&|\/%=]|\|\||&&|<>|!=|<=>|like|or|and|xor|div|mod|rlike|regexp)\s?['"]\s?$/ },

  { id: 'sqli.quote-concat-func', s: 5, l: 1, lits: Q, and: ['select', 'chr', 'char', 'concat', 'cast', 'convert', 'unhex', 'ascii'],
    d: 'string concatenation with a subquery or character function',
    re: /['"]\s?(?:\|\||\+|&)\s?\(?\s?(?:select\b|chr\s?\(|char\s?\(|concat\s?\(|cast\s?\(|convert\s?\(|unhex\s?\(|ascii\s?\()/ },

  // ---- stacked queries ------------------------------------------------------------------------
  { id: 'sqli.stacked-ddl', s: 5, l: 1, lits: [';'], and: STACK_VERBS,
    d: 'stacked DDL statement',
    re: /;\s?(?:drop|truncate|alter|create|rename)\s(?:(?:global\s|local\s)?(?:temp|temporary|unlogged)\s(?:table|sequence|view)|(?:unique\s)?index|materialized\sview|recursive\sview|foreign\s(?:table|data\swrapper)|user\smapping|event\strigger|constraint\strigger|default\sprivileges|text\ssearch|access\smethod|large\sobject|(?:trusted\s)?(?:procedural\s)?language|owned\sby|table|database|schema|view|user|role|group|login|procedure|function|routine|trigger|event|tablespace|sequence|extension|server|system|aggregate|operator|type|domain|cast|rule|policy|publication|subscription|collation|conversion|statistics|transform|or\sreplace)\b/ },

  { id: 'sqli.stacked-dml', s: 5, l: 1, lits: [';'], and: STACK_VERBS,
    d: 'stacked statement',
    re: new RegExp(';\\s?(?:insert\\s(?:ignore\\s)?into\\s' + IDENT + '\\s?(?:\\(|values\\b|select\\b|set\\b)' +
      '|update\\s' + IDENT + '\\sset\\s' + IDENT + '\\s?=' +
      '|delete\\sfrom\\s' + IDENT + '\\s(?:where\\b|using\\b|limit\\b|order\\b)' +
      '|select\\s(?:\\*|\\d|null\\b|@@|count\\s?\\(|[\\w.]{1,40}\\()' +
      '|exec(?:ute)?\\s?(?:\\(|@|master\\b|xp_|sp_|immediate\\b)' +
      '|declare\\s@|shutdown\\b|set\\s@|waitfor\\s(?:delay|time)\\b|call\\s\\w{1,64}\\(' +
      '|backup\\s(?:database|log)\\b|restore\\sdatabase\\b|load\\sdata\\b|attach\\sdatabase\\b|vacuum\\sinto\\b' +
      '|copy\\s[\\w."]{1,64}\\s(?:from|to)\\s|pragma\\s\\w{1,40}\\s?=|handler\\s\\w{1,64}\\s(?:open|read)\\b|begin\\s(?:declare|execute)\\b)') },

  { id: 'sqli.stacked-select', s: 4, l: 1, lits: [';'], and: STACK_VERBS,
    d: 'stacked SELECT statement',
    re: /;\s?select\s[\w.`"\[\]*]{1,64}(?:\s?,\s?[\w.`"\[\]*]{1,64}){0,40}\sfrom\s[\w.`"\[\]]{1,64}\s?(?:$|;|--|#|where\b|limit\b)/ },

  { id: 'sqli.stacked-keyword', s: 1, l: 1, lits: [';'], and: STACK_VERBS,
    d: 'statement separator followed by a SQL verb',
    re: /;\s?(?:select|delete|insert|update|drop|exec|execute|grant|revoke|truncate|alter|create|merge|replace)\b/ },

  // Statements that mean something else in a sentence ("; set the table", "; show more") count only
  // with the grammar a database needs after them.
  { id: 'sqli.stacked-pg', s: 5, l: 1, lits: [';'],
    d: 'stacked session, transaction or maintenance statement',
    re: new RegExp(';\\s?(?:(?:commit|rollback|vacuum|checkpoint|begin|abort)\\s?;' +
      '|vacuum\\s?(?:\\(|full\\b|freeze\\b|verbose\\b|analy[sz]e\\b)' +
      '|(?:commit|rollback|abort|begin|start|end)\\s(?:work|transaction)\\b|rollback\\sto\\s(?:savepoint\\s)?\\w|(?:commit|rollback)\\sprepared\\s?\'' +
      '|set\\s(?:session\\s|local\\s)?(?:(?:role|session\\sauthorization)\\s[\'"]?\\w{1,64}[\'"]?' + '\\s?(?:;|--|#|\\/\\*)' +
        '|transaction\\s(?:isolation|read|snapshot|deferrable|not\\sdeferrable)\\b|session\\scharacteristics\\b|constraints\\s(?:all|[\\w."]{1,64})\\s(?:deferred|immediate)\\b' +
        '|[a-z_][a-z_.]{2,48}\\s?=\\s?[\'"\\w-]|(?:search_path|statement_timeout|lock_timeout|idle_in_transaction_session_timeout|log_statement|log_min_[a-z_]{4,24}|client_min_messages|row_security|session_replication_role|default_transaction_read_only|transaction_read_only|standard_conforming_strings|backslash_quote|work_mem|time\\szone)\\sto\\s)' +
      '|reset\\s(?:role|session\\sauthorization|all|search_path|[a-z]{2,24}_[a-z_]{2,40})' + TAIL +
      '|show\\s(?:all|server_version(?:_num)?|search_path|data_directory|config_file|hba_file|ident_file|is_superuser|transaction\\sisolation\\slevel|listen_addresses|password_encryption|log_directory|[a-z]{2,24}_[a-z_]{2,40})' + TAIL +
      '|do\\s?(?:language\\s\\w{1,16}\\s)?(?:\\$\\w{0,32}\\$|e?\')' +
      '|prepare\\s\\w{1,64}\\s?(?:\\([^)]{0,80}\\)\\s?)?as\\s(?:select|insert|update|delete|with|values)\\b|deallocate\\s(?:prepare\\s)?(?:all\\b|\\w{1,64}' + TAIL + ')' +
      '|explain\\s(?:\\([^)]{0,60}\\)\\s?|analy[sz]e\\s|verbose\\s){0,3}(?:select|insert|update|delete|with|values|table|execute)\\b' +
      '|lock\\s(?:table\\s(?:only\\s)?[\\w."]{1,64}|[\\w."]{1,64}\\sin\\s(?:access|row|share|exclusive)\\b)' +
      '|comment\\son\\s(?:table|column|database|role|schema|function|extension|type|view|index|sequence|constraint|domain|policy|trigger)\\s' +
      '|refresh\\smaterialized\\sview\\b|reindex\\s(?:\\(|table\\b|index\\b|database\\b|schema\\b|system\\b)|cluster\\s[\\w."]{1,64}\\susing\\b|discard\\s(?:all|plans|sequences|temp|temporary)\\b' +
      '|reassign\\sowned\\b|security\\slabel\\b|import\\sforeign\\sschema\\b|load\\s\'|unlisten\\s?\\*' +
      '|notify\\s"?[a-z_]\\w{0,62}"?\\s?,\\s?(?:e?\'|\\$)|(?:select|perform)\\spg_notify\\s?\\(' +
      '|declare\\s\\w{1,64}\\s(?:binary\\s|insensitive\\s|asensitive\\s|no\\sscroll\\s|scroll\\s){0,3}cursor\\b|fetch\\s(?:all|next|prior|first|last|forward|backward|absolute|relative|\\d{1,9})\\b[^;]{0,40}?\\b(?:from|in)\\s\\w' +
      '|values\\s?\\(\\s?(?:-?\\d|\'|null\\b|\\(?\\s?select\\b)|with\\s(?:recursive\\s)?[\\w"]{1,64}\\s?(?:\\([^)]{0,80}\\)\\s?)?as\\s?(?:not\\smaterialized\\s?|materialized\\s?)?\\(' +
      '|copy\\s?\\(\\s?(?:select|with|values|table|insert|update|delete)\\b|copy\\s[\\w."]{1,64}\\s?(?:\\([^)]{0,80}\\)\\s?)?(?:from|to)\\s(?:e?\'|\\$|stdin\\b|stdout\\b|program\\b)' +
      '|(?:grant|revoke)\\s[\\w\\s,()]{1,80}?\\son\\s[^;]{1,100}?\\s(?:to|from)\\s[\\w"]|grant\\s[\\w",\\s]{1,80}?\\sto\\s[\\w",\\s]{1,80}?\\swith\\s(?:admin|inherit|set)\\b' +
      '|merge\\sinto\\s[\\w."]{1,64}\\s(?:as\\s)?[\\w"]{0,64}\\s?using\\b|truncate\\s(?:(?:table|only)\\s[\\w."]|[\\w."]{1,64}\\s?(?:;|--|\\/\\*|,|cascade\\b|restart\\sidentity\\b|continue\\sidentity\\b))' +
      '|delete\\sfrom\\s(?:only\\s)?[\\w."]{1,64}\\s?(?:;|--|\\/\\*|\\*|returning\\b)|execute\\s\\w{1,64}\\s?\\(|analy[sz]e\\s(?:verbose\\s)?[\\w."]{1,64}\\s?(?:\\(|;|--)' +
      '|select\\s(?:all\\s|distinct\\s)?' + PG_ENV + ')') },

  // The same separator directly after a number: the whole value is "5; statement", so verbs that are
  // also ordinary words are accepted with less grammar.
  { id: 'sqli.stacked-number', s: 5, l: 1, lits: [';'], and: ['vacuum', 'analy', 'checkpoint', 'commit', 'rollback', 'abort', 'begin', 'end', 'listen', 'notify', 'set ', 'reset', 'show', 'table', 'truncate', 'grant', 'revoke', 'reindex', 'cluster', 'discard', 'savepoint', 'release', 'execute', 'call', 'close', 'lock'],
    d: 'number followed by a second statement',
    re: new RegExp(NUM_BREAK + '(?:(?:vacuum|analy[sz]e|checkpoint|commit|rollback|abort|begin|end|discard\\sall|reindex|cluster)' + TAIL +
      '|(?:vacuum|analy[sz]e|reindex|cluster|table|listen|unlisten|notify|savepoint|release|close|truncate|lock)\\s(?:(?:table|only|index|savepoint|verbose|full)\\s)?' + NAME + TAIL +
      '|set\\s(?:session\\s|local\\s)?(?:role|session\\sauthorization)\\s[\'"]?\\w{1,64}[\'"]?' + TAIL +
      '|reset\\s(?:role|session\\sauthorization|all)\\b|show\\s[a-z_]{2,48}' + TAIL +
      '|(?:grant|revoke)\\s[\\w"]{1,64}(?:\\s?,\\s?[\\w"]{1,64}){0,8}\\s(?:to|from)\\s[\\w"]{1,64}' + TAIL +
      '|(?:execute|call)\\s[\\w."]{1,64}\\s?(?:\\(|;|--|$))') },

  { id: 'sqli.stacked-quote', s: 5, l: 1, lits: Q, and: ['vacuum', 'analy', 'checkpoint', 'commit', 'rollback', 'abort', 'listen', 'notify', 'set ', 'reset', 'truncate', 'grant', 'revoke', 'reindex', 'cluster', 'discard', 'savepoint'],
    d: 'quote break-out followed by a second statement',
    re: new RegExp(QUOTE_BREAK + '(?:(?:vacuum|analy[sz]e|checkpoint|commit|rollback|abort|discard\\sall|reindex|cluster)' + CUT +
      '|(?:vacuum|analy[sz]e|reindex|cluster|listen|unlisten|notify|savepoint|truncate)\\s(?:(?:table|only|index|verbose|full)\\s)?' + NAME + CUT +
      '|set\\s(?:session\\s|local\\s)?(?:role|session\\sauthorization)\\s[\'"]?\\w{1,64}[\'"]?' + CUT +
      '|reset\\s(?:role|session\\sauthorization|all)' + CUT +
      '|(?:grant|revoke)\\s[\\w"]{1,64}(?:\\s?,\\s?[\\w"]{1,64}){0,8}\\s(?:to|from)\\s[\\w"]{1,64}' + CUT + ')') },

  // ---- SELECT shapes ----------------------------------------------------------------------------
  { id: 'sqli.select-shape', s: 4, l: 1, lits: ['select'],
    d: 'SELECT statement',
    re: new RegExp('\\bselect\\s(?:all\\s|distinct\\s)?(?:\\*\\sfrom\\s[\\w.`"\\[\\]#@(]' +
      '|count\\s?\\(\\s?(?:\\*|\\d{1,4}|distinct\\b|[\\w.]{1,40})\\s?\\)\\s?(?:from\\b|,)' +
      '|@@\\w' +
      '|(?:version|user|database|current_user|system_user|session_user|schema|sleep|pg_sleep|benchmark|load_file|char|chr|concat|concat_ws|group_concat|unhex|md5|sha1|sha2|substring|substr|mid|hex|extractvalue|updatexml|sqlite_version|current_database|current_schema|user_name|db_name|host_name|ifnull|nullif|coalesce|cast|convert|ascii|ord|length|count|sum|min|max|avg)\\(' +
      '|' + IDENT + '(?:\\s?,\\s?[\\w.`"\\[\\]*()]{1,64}){0,40}\\sfrom\\s[\\w.`"\\[\\]#@(]{1,64}\\s?(?:where\\b|limit\\s\\d|order\\sby\\b|group\\sby\\b|union\\b|--|#|;|\\)))') },

  { id: 'sqli.select-from', s: 2, l: 1, lits: ['select'],
    d: 'SELECT ... FROM',
    re: /\bselect\s[\w.`"\[\]*,()@\s]{1,100}?\sfrom\s[\w.`"\[\]#@(]/ },

  { id: 'sqli.subquery', s: 4, l: 1, lits: ['select'],
    d: 'sub-select inside an expression',
    re: new RegExp('(?:\\b(?:and|or|not|where|having|when|then|else|xor|in|exists)\\b|[=<>,+\\-*/|(])\\s?\\(\\s?select\\s(?:\\*|\\d|null\\b|count\\b|@@|[\\w.]{1,40}\\(|' + IDENT + '\\sfrom\\b|' + IDENT + '\\s?,|case\\b|top\\b|distinct\\b|[\'"])') },

  // ---- time, error and out-of-band channels ------------------------------------------------------
  { id: 'sqli.time-func', s: 5, l: 1, lits: ['sleep', 'benchmark', 'waitfor', 'dbms_', 'randomblob', 'generate_series'],
    d: 'time-delay function',
    // "sleep (8 hours)" is a sentence: with a space before the parenthesis only a closed number counts.
    re: /\b(?:pg_sleep(?:_for|_until)?|dbms_lock\.sleep|dbms_session\.sleep)\s?\(|\bdbms_pipe\.receive_message\b|\bsleep\s?\(\s?(?:\d{1,6}(?:\.\d{1,3})?|['"]\d{1,6}['"])\s?\)|\bsleep\s?\(\s?(?:select\b|if\s?\(|case\b|@)|\bsleep\(\s?(?:-?\d|0x|\(|['"]|[a-z_][\w.]{0,40}\s?[-+*\/)])|\bbenchmark\s?\(\s?(?:\d{1,12}\s?,|0x|@|\(\s?select\b|select\b)|\bwaitfor\s(?:delay|time)\b|\brandomblob\s?\(|\bgenerate_series\s?\(\s?-?\d{1,12}\s?,\s?(?:\d{6,12}|\d{1,6}\s?\*\s?\d{3,9}|\d{1,3}e\d)/ },

  { id: 'sqli.danger-func', s: 5, l: 1,
    lits: ['xp_', 'sp_', 'load_file', 'outfile', 'dumpfile', 'utl_', 'dbms_', 'pg_read', 'pg_ls', 'pg_stat_file', 'lo_import', 'lo_export', 'openrowset', 'opendatasource', 'openquery', 'load_extension', 'infile', 'sys_eval', 'sys_exec', 'copy ', 'attach '],
    d: 'file, network or command primitive of a database',
    re: /\bxp_(?:cmdshell|dirtree|regread|regwrite|fileexist|servicecontrol|availablemedia|enumdsn|loginconfig|makecab|ntsec_enumdomains|subdirs|regdeletekey|regenumkeys|terminate_process)\b|\bsp_(?:executesql|oacreate|oamethod|configure|addextendedproc|makewebtask|password|addlogin|addsrvrolemember|execute_external_script)\b|\bload_file\s?\(|\binto\s(?:out|dump)file\b|\bload\sdata\s(?:local\s)?infile\b|\butl_(?:http|inaddr|file|smtp|tcp|url|mail)\b|\bdbms_(?:xmlgen|xmlquery|java|scheduler|ldap|aw|advisor)\.\w|\bpg_(?:read_file|read_binary_file|ls_dir|stat_file)\s?\(|\blo_(?:import|export)\s?\(|\bopenrowset\b|\bopen(?:datasource|query)\s?\(|\bload_extension\s?\(|\bsys_(?:eval|exec)\s?\(|\bcopy\s[\w."]{1,64}\s(?:from|to)\sprogram\b|\battach\s(?:database\s)?['"][^'"]{0,200}['"]\sas\s\w/ },

  { id: 'sqli.error-based', s: 5, l: 1,
    lits: ['extractvalue', 'updatexml', 'xmltype', 'gtid_sub', 'json_keys', 'geometrycollection', 'multipoint', 'polygon', 'linestring', 'procedure analyse', 'exp(', 'convert(', 'ctxsys', 'ordsys', 'floor(', 'name_const'],
    d: 'error-based extraction function',
    re: /\b(?:extractvalue|updatexml)\s?\(|\bxmltype\s?\(\s?(?:\(|chr|['"]<)|\bgtid_subs(?:et|tract)\s?\(|\bjson_keys\s?\(\s?\(|\b(?:geometrycollection|multipoint|multipolygon|multilinestring|polygon|linestring)\s?\(\s?\(\s?select|\bprocedure\sanalyse\s?\(|\bexp\s?\(\s?~|\bconvert\s?\(\s?int\s?,|\bctxsys\.drithsx|\bordsys\.ord_dicom|\bfloor\s?\(\s?rand\s?\(\s?\d{0,6}\s?\)\s?\*\s?\d|\bname_const\s?\(/ },

  { id: 'sqli.schema-probe', s: 5, l: 1,
    lits: ['information_schema', 'pg_catalog', 'pg_shadow', 'pg_authid', 'pg_roles', 'pg_stat_activity', 'mysql.', 'sysobjects', 'syscolumns', 'sysusers', 'syslogins', 'sysdatabases', 'sysprocesses', 'sqlite_', '_tables', '_tab_columns', '_users', 'v$', '@@', 'msys', 'sys.', 'syscat.', 'sysibm.', 'rdb$'],
    d: 'database catalogue probing',
    re: /\binformation_schema\b|\bpg_(?:catalog|shadow|authid|roles|stat_activity)\b|\bmysql\.(?:user|db|func|proc)\b|\bsys(?:objects|columns|users|logins|databases|processes)\b|\bsqlite_(?:master|schema|temp_master|sequence)\b|\b(?:all|user|dba)_(?:tables|tab_columns|users|objects|source|views)\b|\bv\$(?:version|instance|session|database)\b|@@(?:version(?:_[a-z_]{2,24})?|innodb_version|datadir|hostname|basedir|servername|servicename|global\.|session\.|secure_file_priv|plugin_dir|tmpdir|language|spid|microsoftversion|have_ssl|general_log(?:_file)?|log_error|sql_mode|port|socket)\b|\bmsys(?:objects|accessobjects|aces)\b|\bsys\.(?:tables|columns|objects|databases|schemas|sql_logins|user\$|all_tables|sysprocesses|server_principals|configurations)\b|\b(?:syscat|sysibm)\.\w|\brdb\$(?:relations|fields|database)\b/ },

  // ---- comment termination -------------------------------------------------------------------------
  { id: 'sqli.quote-comment-end', s: 5, l: 1, lits: Q,
    d: 'quote break-out terminated by a SQL comment',
    re: /['"`]\s?\)*\s?(?:;\s?)?(?:--|#|\/\*)\s?-?\s?$/ },

  { id: 'sqli.quote-comment', s: 3, l: 1, lits: Q,
    d: 'quote followed by a SQL comment marker',
    re: /['"`]\s?\)*\s?(?:--\s|#|\/\*)/ },

  { id: 'sqli.mysql-exec-comment', s: 4, l: 1, lits: ['/*!'],
    d: 'MySQL executable comment',
    re: /\/\*!\d{0,6}\s?[a-z(]/ },

  { id: 'sqli.num-comment', s: 4, l: 1, w: LOC.ALL & ~LOC.BODY & ~LOC.WS, lits: ['--', '#', '/*'],
    d: 'numeric value followed by a SQL comment',
    re: /^\s?-?\d{1,16}\s?\)*\s?(?:--(?:\s|$)|#|\/\*)/ },

  { id: 'sqli.order-by-probe', s: 4, l: 1, lits: ['order by', 'group by'],
    d: 'ORDER BY column-count probing',
    re: /(?:['"`)]|\d|\bnull)\s?(?:order|group)\sby\s\d{1,4}\s?(?:--|#|\/\*|,\s?\d|$|asc\b|desc\b)/ },

  // ---- encoding helpers and blind extraction ---------------------------------------------------------
  { id: 'sqli.char-func', s: 4, l: 1, lits: ['char(', 'char (', 'chr(', 'chr ('],
    d: 'CHAR()/CHR() string building',
    re: /\bn?char\s?\(\s?\d{1,3}(?:\s?,\s?\d{1,3}){2,64}\s?\)|\bchr\s?\(\s?\d{1,3}\s?\)\s?\|\|\s?chr\s?\(|\bchar\s?\(\s?\d{1,3}\s?\)\s?\+\s?char\s?\(/ },

  { id: 'sqli.agg-func', s: 4, l: 1, lits: ['group_concat', 'string_agg', 'listagg', 'array_agg', 'json_arrayagg', 'xmlagg', 'wm_concat', 'json_agg', 'jsonb_agg', 'object_agg', 'row_to_json', 'array_to_json'],
    d: 'row-aggregation function',
    re: /\b(?:group_concat|string_agg|listagg|array_agg|json_arrayagg|xmlagg|wm_concat|jsonb?_agg|jsonb?_object_agg|row_to_json|array_to_json)\s?\(/ },

  { id: 'sqli.func-probe', s: 4, l: 1,
    lits: ['substring(', 'substr(', 'mid(', 'ascii(', 'ord(', 'hex(', 'unhex(', 'length(', 'char_length(', 'bit_length(', 'md5(', 'sha1(', 'lpad(', 'rpad(', 'reverse(', 'ifnull(', 'nullif(', 'coalesce(', 'if(', 'iif(', 'nvl(', 'decode(', 'elt(', 'make_set(', 'export_set(', 'to_char(', 'cast(', 'convert(', 'concat(', 'concat_ws(', 'lower(', 'upper(', 'left(', 'right(', 'strcmp(', 'instr(', 'locate(', 'position(', 'greatest(', 'least('],
    d: 'SQL function applied to a subquery or system value',
    re: /\b(?:substring|substr|mid|ascii|ord|hex|unhex|length|char_length|bit_length|md5|sha1|lpad|rpad|reverse|ifnull|nullif|coalesce|if|iif|nvl|decode|elt|make_set|export_set|to_char|cast|convert|concat|concat_ws|lower|upper|left|right|strcmp|instr|locate|position|greatest|least)\([^)]{0,80}?(?:\bselect\b|@@\w|\b(?:user|version|database|schema|current_user|system_user|session_user|current_database)\(\s?\))/ },

  { id: 'sqli.conditional', s: 4, l: 1, lits: ['if(', 'iif(', 'elt(', 'case when'],
    d: 'conditional expression used for blind extraction',
    re: /\b(?:and|or)\s\(?\s?(?:if\(|iif\(|elt\(|case\swhen\b)|\bcase\swhen\b[^;]{1,80}?\bthen\b/ },

  { id: 'sqli.json-func', s: 4, l: 1, lits: ['json_', 'jsonb_', '@>', '<@'],
    d: 'JSON SQL function or operator used to evade filters',
    re: /\bjson_(?:extract|depth|type|length|valid|quote|unquote|contains|contains_path|search|array|object|keys|overlaps|value|merge|merge_patch|set|insert|replace|remove|array_length)\s?\(|\bjsonb?_(?:typeof|array_length|extract_path|extract_path_text|build_object|build_array|each|object_keys|path_query|path_exists)\s?\(|['"`)\d]\s?(?:or|and)\s.{0,60}?(?:@>|<@)\s?['"\d{\[]/ },

  { id: 'sqli.hex-literal', s: 2, l: 2, lits: ['0x'],
    d: 'long hexadecimal literal',
    re: /\b0x[0-9a-f]{16,}\b/ },

  // ---- dialect specifics -----------------------------------------------------------------------------
  { id: 'sqli.mssql', s: 5, l: 1,
    lits: ['exec', 'declare', 'bulk insert', 'db_name', 'host_name', 'suser_', 'is_srvrole', 'has_dbaccess', 'cast('],
    d: 'SQL Server specific payload',
    re: /;\s?(?:exec|execute)\s?(?:\(|@|master\b|xp_|sp_)|\bdeclare\s@\w{1,64}\s(?:n?varchar|n?char|int|bigint|cursor|table|sysname)\b|\bbulk\sinsert\b|\bcast\s?\(\s?0x|\bexec\s?\(\s?(?:@|char\s?\(|['"])|\b(?:db_name|host_name|suser_s?name|is_srvrolemember|has_dbaccess)\s?\(/ },

  { id: 'sqli.postgres', s: 5, l: 1,
    lits: ['current_setting', '_to_xml', 'dblink', 'current_database', 'current_schema', 'current_query', 'inet_server_', 'inet_client_', 'getpgusername', 'copy (', 'copy(', 'language', '_privilege', 'txid_current'],
    d: 'PostgreSQL specific payload',
    re: /(?<![.\w>$])current_setting\s?\(\s?(?:e?['"]|\$)|\b(?:query|database|table|schema|cursor)_to_xml(?:schema|_and_xmlschema)?\s?\(|\bdblink(?:_[a-z_]{2,24})?\s?\(|\bcurrent_(?:database|schemas?|query)\s?\(|\binet_(?:server|client)_(?:addr|port)\s?\(|\bgetpgusername\s?\(|\bhas_(?:table|schema|database|column|any_column|function|sequence|server|tablespace|type|language|foreign_data_wrapper|largeobject|parameter)_privilege\s?\(|\btxid_current(?:_snapshot|_if_assigned)?\s?\(|\bcopy\s?\(\s?(?:select|with|values|table)\b|\bcreate\s(?:or\sreplace\s)?function\b.{0,80}?\blanguage\s(?:plpgsql|plpython|plperl|c|sql)\b/ },

  { id: 'sqli.pg-cast', s: 3, l: 2, lits: ['::'],
    d: 'PostgreSQL cast used to force an error',
    re: /::(?:int|integer|int4|int8|text|varchar|regclass|bool|numeric|json|jsonb)\b\s?(?:--|;|\)|$|=|,)/ },

  { id: 'sqli.oracle', s: 4, l: 1, lits: ['from dual', 'rownum', 'sys_context', 'all_users', 'utl_', 'ctxsys'],
    d: 'Oracle specific payload',
    re: /\bselect\b.{0,80}?\bfrom\sdual\b|\brownum\s?(?:=|<|>)\s?\d|\bsys_context\s?\(|\bfrom\sall_users\b/ },

  { id: 'sqli.sqlite', s: 4, l: 1, lits: ['sqlite_version', 'zeroblob', 'typeof('],
    d: 'SQLite specific payload',
    re: /\bsqlite_version\s?\(\s?\)|\bzeroblob\s?\(\s?\d{5,}|\btypeof\([^)]{0,40}?\bselect\b/ },

  // ---- PostgreSQL: functions and catalogues with no use in a request value ----------------------------------
  { id: 'sqli.pg-admin-func', s: 5, l: 1, lits: ['pg_', 'lo_', 'loread', 'lowrite', 'set_config'],
    d: 'PostgreSQL server-side function: backend control, advisory locks, large objects, settings',
    re: /\bpg_(?:terminate_backend|cancel_backend|reload_conf|rotate_logfile|switch_wal|switch_xlog|create_restore_point|promote|logical_emit_message|notify|file_write|file_unlink|file_rename|file_sync|logdir_ls|ls_logdir|ls_waldir|ls_tmpdir|ls_archive_statusdir|current_logfile|(?:try_)?advisory_(?:xact_)?lock(?:_shared)?|advisory_unlock(?:_all|_shared)?|postmaster_start_time|conf_load_time|is_in_recovery|backend_pid|current_wal_lsn|current_xlog_location|my_temp_schema|has_role|get_userbyid|get_functiondef|get_viewdef|get_triggerdef|get_constraintdef|get_indexdef|get_keywords|get_expr|get_serial_sequence|tablespace_location|export_snapshot|stat_get_activity|stat_reset|show_all_settings|database_size|total_relation_size|relation_size|relation_filepath|read_server_files|write_server_files|execute_server_program)\s?\(|\blo_(?:from_bytea|get|put|create|creat|unlink|open|close|lseek(?:64)?|tell(?:64)?|truncate(?:64)?)\s?\(|\b(?:loread|lowrite)\s?\(|(?<![.\w>$])set_config\s?\(\s?(?:e?['"]|\$)/ },

  // "PG_USER=app" and "pg_database: shop" are how a configuration file names a connection setting; a query never writes that.
  { id: 'sqli.pg-catalog', s: 5, l: 1, lits: ['pg_'],
    d: 'PostgreSQL system catalogue or view',
    re: /\bpg_(?:user|tables|class|attribute|namespace|proc|database|settings|views|indexes|type|auth_members|hba_file_rules|file_settings|extension|available_extensions|language|largeobject(?:_metadata)?|group|matviews|sequences|trigger|constraint|index|description|depend|tablespace|policies|policy|rules|locks|cursors|prepared_statements|prepared_xacts|user_mappings?|foreign_(?:server|table|data_wrapper)|default_acl|db_role_setting|seclabels?|event_trigger|publication|subscription|replication_slots|stat_(?:user_tables|all_tables|sys_tables|replication|ssl|database|user_indexes|wal_receiver|subscription|bgwriter|user_functions)|statio_[a-z_]{3,30}|stats|aggregate|attrdef|inherits|opclass|operator|rewrite|shdepend|shdescription|statistic|timezone_names)\b(?!\s?(?:=|:(?!:)))/ },

  { id: 'sqli.pg-role-name', s: 5, l: 1, lits: ['pg_'],
    d: 'PostgreSQL predefined role that reads files, writes files or runs programs',
    re: /\bpg_(?:read_server_files|write_server_files|execute_server_program|read_all_data|write_all_data|read_all_settings|read_all_stats|signal_backend|stat_scan_tables|database_owner)\b/ },

  // ---- PostgreSQL: session values (PGSQL-25) ------------------------------------------------------------------
  // version(), current_user and session_user are refused where only a query can put them: after SELECT,
  // in a condition, next to the concatenation operator or under a cast.
  { id: 'sqli.pg-env', s: 5, l: 1, lits: ['version', 'current_user', 'session_user', 'current_role', 'current_catalog', 'current_schema'],
    d: 'session value read inside a query expression',
    re: new RegExp('\\bselect\\s(?:all\\s|distinct\\s)?' + PG_ENV + '(?![\\w.(])' +
      '|\\b(?:and|or|not|where|having|when|then|else)\\s\\(*\\s?' + PG_ENV + '\\s?\\)*\\s?(?:=|<>|!=|[<>]|~|::|\\|\\||\\s(?:like|ilike|is|in|between|similar)\\b)' +
      '|\\|\\|\\s?\\(*\\s?' + PG_ENV + '(?![\\w.(])|' + PG_ENV + '\\s?\\)*\\s?(?:\\|\\||::\\s?[a-z])' +
      '|(?<![.\\w$])version\\s?\\(\\s?\\)\\s?(?:~|\\s(?:like|ilike|similar\\sto)\\s?\')') },

  { id: 'sqli.pg-env-call', s: 3, l: 1, lits: ['version()', 'version ()', 'version( )'],
    d: 'version() call',
    re: /(?<![.\w$])version\s?\(\s?\)/ },

  { id: 'sqli.pg-env-word', s: 1, l: 1, lits: ['current_user', 'session_user', 'current_role', 'set role', 'set session', 'reset role', 'reset session'],
    d: 'session identifier or role statement as a lone word',
    re: /\b(?:current_user|session_user|current_role)\b|\b(?:re)?set\s(?:session\s|local\s)?(?:role|session\sauthorization)\b/ },

  // ---- PostgreSQL: error-based and boolean extraction (PGSQL-16, PGSQL-17) -----------------------------------
  { id: 'sqli.pg-error-cast', s: 5, l: 1, lits: ['::', 'cast'],
    d: 'cast that forces a conversion error carrying query output',
    re: new RegExp('\\(\\s?select\\b[^;]{1,200}?\\)\\s?::\\s?[a-z]' +
      '|\\bcast\\s?\\([^;]{0,120}?(?:\\|\\||\\bchr\\s?\\(|\\bselect\\b|\\bversion\\s?\\(|\\bcurrent_(?:user|database|setting|schema)|\\bsession_user)[^;]{0,120}?\\sas\\s' + PG_TYPE + '\\b' +
      '|\\|\\|[^;]{0,80}?\\)\\s?::\\s?' + PG_TYPE + '\\b') },

  { id: 'sqli.cast-expr', s: 4, l: 1, lits: ['cast'],
    d: 'CAST inside a comparison or a select list',
    re: new RegExp('(?:[=<>(,|]|\\b(?:and|or|not|select|when|then|else|by|where|having)\\s)\\s?cast\\s?\\([^;]{1,120}?\\sas\\s(?:' + PG_TYPE + '|signed|unsigned|n?varchar|n?char|datetime|binary)\\b') },

  { id: 'sqli.pg-cast-literal', s: 4, l: 1, lits: ['::'],
    d: 'PostgreSQL cast applied to a literal or a closed expression',
    re: new RegExp('(?:\\d|[\'")\\]])\\s?::\\s?' + PG_TYPE + '\\b') },

  { id: 'sqli.blind-compare', s: 4, l: 1, lits: ['and ', 'or ', 'when ', 'where ', 'not '], and: ['('],
    d: 'string function compared to a value, the unit of blind extraction',
    re: /\b(?:and|or|when|where|not)\s\(*\s?(?:ascii|ord|substr(?:ing)?|mid|left|right|length|char_length|octet_length|bit_length|position|strpos|lpad|rpad|md5|lower|upper|get_byte|get_bit|encode|to_hex|chr|coalesce|nullif|translate|btrim|split_part|regexp_[a-z_]{4,16}|starts_with)\([^;]{1,120}?\)\s?(?:=|<>|!=|<=?|>=?|~|\s(?:like|ilike|between|in|is|similar)\b)\s?(?:['\d(]|chr\b|char\b|null\b|true\b|false\b)/ },

  // A value that is a number and then a condition is not a number.
  // Two numbers compared with nothing else around them is also how people write arithmetic
  // ("2 and 2 = 4"), so that form needs an injection tail: a comment, a statement separator or a
  // quoted number. Everything else here is already SQL a value has no business carrying.
  { id: 'sqli.num-bool', s: 4, l: 1, lits: [' and ', ' or ', ' xor '],
    d: 'numeric value followed by a boolean condition',
    re: /^\s?-?\d{1,16}\s?\)*\s(?:and|or|xor)\s(?:not\s)?\(*\s?(?:(?:'-?\d{1,16}'|"-?\d{1,16}"|-?\d{1,16})\s?(?:=|<>|!=|<=?|>=?)\s?(?:'-?\d{1,16}'|"-?\d{1,16}"|-?\d{1,16})\s?\)*\s?(?:--.{0,24}|#.{0,24}|\/\*.{0,24}|;.{0,24})$|['"]-?\d{1,16}['"]\s?(?:=|<>|!=|<=?|>=?)\s?['"]?-?\d{1,16}['"]?|[a-z_$"][\w.$"]{0,63}\s?(?:<>|!=|<=?|>=?|=)\s?(?:'|\d|\(\s?select\b|[a-z_]\w{0,40}\()|[a-z_$"][\w.$"]{0,63}\s(?:(?:not\s)?(?:like|ilike)\s?'|is\s(?:not\s)?null\b|(?:not\s)?in\s?\(|between\s['\d])|(?:not\s)?exists\s?\(|\(\s?select\b|(?:true|false|null)\s?\)*\s?(?:--|#|\/\*|;|$))/ },

  // ---- PostgreSQL: out-of-band, files and code (PGSQL-20 to PGSQL-22) -----------------------------------------
  { id: 'sqli.pg-copy', s: 5, l: 1, lits: ['copy'],
    d: 'COPY to or from a file or a program',
    re: /\bcopy\s(?:[\w."]{1,64}\s?(?:\([^)]{0,80}\)\s?)?|\([^;]{1,160}?\)\s?)(?:from|to)\s(?:program\s?(?:e?'|\$)|(?:e?'|\$\$)(?:\/|[a-z]:[\\\/]|\\\\|\.\.?[\\\/]|~\/)[^']{0,200}(?:'|\$\$)\s?(?:$|;|--|#|\/\*|\)|\(|with\b|delimiter\b|csv\b|binary\b|null\b|header\b|encoding\b|where\b)|std(?:in|out)\b\s?(?:$|;|--|\(|with\b|delimiter\b|csv\b|binary\b))|\b(?:from|to)\sprogram\s?(?:e?'|\$\$)\s?(?:\/|[a-z]{2,12}\s|[a-z]{2,12}'|\$\()/ },

  { id: 'sqli.pg-foreign', s: 5, l: 1, lits: ['foreign', 'create server', 'user mapping', '_fdw', 'create extension', 'options'],
    d: 'foreign data wrapper, foreign server or an extension that reaches outside the database',
    re: /\bcreate\sserver\s(?:if\snot\sexists\s)?[\w"]{1,64}\s(?:type\s|version\s|foreign\sdata\swrapper\b)|\b(?:create|alter|drop)\sforeign\s(?:table\s(?:if\s(?:not\s)?exists\s)?[\w."]{1,64}\s?(?:\(|partition\b|server\b|options\b|cascade\b|;|--)|data\swrapper\s\w)|\b(?:create|alter|drop)\suser\smapping\s(?:if\s(?:not\s)?exists\s)?for\s|\bimport\sforeign\sschema\s|\bcreate\sextension\s(?:if\snot\sexists\s)?["']?(?:postgres_fdw|file_fdw|dblink|adminpack|pageinspect|pg_execute_[a-z_]{3,24}|plpython[23]?u?|plperlu?|pltclu?|plsh|pljava|plv8|pllua[a-z]{0,2}|lo|xml2)\b|\boptions\s?\(\s?(?:host|hostaddr|dbname|port|user|password|filename|program|servername)\s'/ },

  { id: 'sqli.pg-code', s: 5, l: 1, lits: ['language', 'create ', 'do $', 'do language', 'do$', '.so'],
    d: 'server-side code: untrusted language, function definition or anonymous block',
    re: /\blanguage\s['"]?(?:plpython[23]?u|plperlu|pltclu|plsh|pljava|plv8|pllua[a-z]{0,2}|plr)\b|\bcreate\s(?:or\sreplace\s)?(?:trusted\s)?(?:procedural\s)?language\s['"]?pl[a-z0-9]{1,12}\b|\bcreate\s(?:or\sreplace\s)?(?:function|procedure)\s[\w."]{1,64}\s?\([^)]{0,120}\)\s?(?:returns\s|language\s|as\s?(?:'|\$)|security\s|immutable\b|stable\b|volatile\b|strict\b)|\bdo\s?(?:language\s\w{1,16}\s)?\$\w{0,32}\$\s?(?:begin|declare|<<|perform|import|execute|raise|copy|select|create|drop|insert|update|delete)\b|\bas\s?'[^']{1,160}\.(?:so|dll|dylib)(?:\.\d{1,3}){0,3}'\s?,\s?'|\breturns\s(?:setof\s)?[\w.]{2,24}\s(?:as\s?\$|language\s\w{1,16}\s(?:as\b|strict\b|immutable\b|volatile\b|security\b))/ },

  { id: 'sqli.pg-untrusted-word', s: 3, l: 1, lits: ['plpython', 'plperlu', 'pltclu', '_fdw'],
    d: 'name of an untrusted procedural language or of a foreign data wrapper',
    re: /\b(?:plpython[23]?u|plperlu|pltclu|postgres_fdw|file_fdw|dblink_fdw|mysql_fdw|oracle_fdw|tds_fdw)\b/ },

  // ---- PostgreSQL: quote-free encodings (PGSQL-27) ------------------------------------------------------------
  // "$$" is also a price range. A dollar-quoted string counts where a string literal can stand in a query.
  { id: 'sqli.dollar-quote', s: 4, l: 1, lits: ['$'], and: ['=', '||', '(', 'select', 'like', 'as', 'do', 'execute'],
    d: 'dollar-quoted string literal in a query position',
    re: /(?:=|\|\||\w\(|,\s?\w{0,40}\(?|\b(?:select|like|ilike|execute|then|else|when|values)\s)\s?\$([a-z_]\w{0,30})?\$[^$]{0,256}\$\1\$|\b(?:do|as)\s?\$([a-z_]\w{0,30})?\$\s?(?:begin|declare|select|import|perform|copy|create|drop|insert|update|delete|execute|raise|return)\b/,
    post: (m) => /\$\w{0,31}\$[^$]{0,256}[a-z0-9][^$]{0,256}\$/.test(m[0]) || m[2] !== undefined || /^(?:do|as)/.test(m[0]) },

  { id: 'sqli.pg-string-form', s: 4, l: 1, lits: ["e'", "u&'", 'u&"', "x'", "b'"],
    d: 'escape, Unicode-escape or bit string literal in a query position',
    re: /(?:[=(,|]|\b(?:select|like|ilike|and|or|where|then|else|when|values|from|program|to)\s)\s?e'[^']{0,128}'|\bu&['"][^'"]{0,128}['"]|(?:[=(,|]|\b(?:select|and|or|where|like)\s)\s?[xb]'[0-9a-f]{2,128}'/ },

  { id: 'sqli.pg-decode', s: 4, l: 1, lits: ['convert_from', 'convert_to', 'decode', 'encode', 'unistr', 'quote_literal', 'quote_ident', 'quote_nullable', 'to_hex', 'chr'],
    d: 'decoding or re-encoding function used to build a string without quotes',
    re: /(?<![.\w$])convert_(?:from|to)\s?\(|(?<![.\w$])(?:en|de)code\s?\([^;]{1,200}?,\s?'(?:hex|base64|escape)'\s?\)|(?<![.\w$])(?:unistr|quote_literal|quote_nullable)\s?\(|['")\w]\s?\|\|\s?chr\s?\(\s?\d|\bchr\s?\(\s?\d{1,7}\s?\)\s?\|\||(?:[=<>(,]|\b(?:and|or|select|like)\s)\s?(?:chr|to_hex)\s?\(\s?\d{1,7}\s?\)/ },

  { id: 'sqli.quote-concat', s: 4, l: 1, lits: ["'"], and: ['||'],
    d: 'quote break-out re-joined with the concatenation operator',
    re: /^[^'"]{0,64}'\s?\|\|\s?'[^'"]{0,64}$|'\s?\|\|\s?\(?[\w.()\s,:]{1,80}?\)?\s?\|\|\s?'/ },

  // ---- PostgreSQL: array and JSON operators (PGSQL-28) --------------------------------------------------------
  { id: 'sqli.pg-array-json', s: 4, l: 1, lits: ['array', '->>', '#>', '->', 'unnest', 'any', 'all', 'some'],
    d: 'array or JSON operator used inside a query expression',
    re: /\barray\s?\(\s?select\b|\barray\s?\[[^\]]{0,120}?(?:::|\bselect\b|\(\s?\))|(?:@>|<@|=)\s?(?:any\s?\(\s?)?array\s?\[|\b(?:any|all|some)\s?\(\s?(?:array\s?\[|'\{|\(?\s?select\s(?:\*|\d|null\b|[\w.]{1,40}\(|[\w."]{1,64}\sfrom\b))|\bunnest\s?\(\s?(?:array\b|'\{|string_to_array\b|\(?\s?select\b)|->>\s?'[^']{0,64}'|#>>?\s?'\{|->\s?'[^']{0,64}'\s?(?:->|#>|::|=|[<>]|\s(?:is|like|in)\b)|\(\s?select\b[^;]{1,160}?\)\s?\[\d{1,4}\]/ },

  // ---- PostgreSQL: privileges and session (PGSQL-29) ----------------------------------------------------------
  { id: 'sqli.pg-privilege', s: 5, l: 1, lits: ['alter ', 'create ', 'grant ', 'revoke ', 'reassign ', 'security definer'],
    d: 'role, privilege or ownership change',
    re: /\balter\ssystem\s(?:set|reset)\s\w|\balter\s(?:role|user|group)\s[\w"]{1,64}\s(?:with\s)?(?:superuser|nosuperuser|createdb|createrole|replication|bypassrls|nologin|(?:encrypted\s)?password\s?(?:e?'|null\b)|valid\suntil\s?'|set\s[a-z_.]{2,48}\s?(?:=|\sto\s)|rename\sto\s)|\bcreate\s(?:role|user)\s[\w"]{1,64}\s(?:with\s)?(?:superuser|createdb|createrole|replication|bypassrls|(?:encrypted\s)?password\s?e?'|in\srole\s|login\s(?:superuser|password|createdb)|nologin\b)|\b(?:grant|revoke)\s(?:grant\soption\sfor\s)?(?:all(?:\sprivileges)?|(?:select|insert|update|delete|truncate|references|trigger|usage|execute|create|connect|temp|temporary)(?:\s?,\s?[a-z]{4,10}){0,8})\son\s(?:(?:all\s)?(?:tables?|sequences?|functions?|schema|database|procedures?|routines?|language|large\sobject|foreign\s[a-z ]{4,16})\s)?[\w."*]{1,64}(?:\s?,\s?[\w."]{1,64}){0,8}\s(?:in\sschema\s[\w"]{1,64}\s)?(?:to|from)\s[\w"]|\bgrant\s[\w"]{1,64}(?:\s?,\s?[\w"]{1,64}){0,8}\sto\s[\w"]{1,64}\swith\s(?:admin|inherit|set)\s(?:option|true|false)\b|\balter\sdefault\sprivileges\b|\balter\s(?:table|schema|database|function|view|sequence|type|materialized\sview|procedure|domain)\s[\w."()]{1,80}\sowner\sto\s|\balter\s(?:database|role|user)\s[\w"]{1,64}\s(?:in\sdatabase\s[\w"]{1,64}\s)?(?:re)?set\s[a-z_.]{2,48}|\breassign\sowned\sby\s/ },

  { id: 'sqli.pg-session', s: 4, l: 1, lits: ['set '],
    d: 'session setting changed from a request value',
    re: /\bset\s(?:session\s|local\s)?(?:search_path|role|session_authorization|row_security|statement_timeout|lock_timeout|idle_in_transaction_session_timeout|log_statement|log_min_[a-z_]{4,24}|client_min_messages|default_transaction_read_only|transaction_read_only|session_replication_role|standard_conforming_strings|backslash_quote|work_mem)\s?(?:=|\sto\s)|\bset\ssession\scharacteristics\sas\stransaction\b|\bset\sconstraints\sall\s(?:deferred|immediate)\b/ },

  // ---- PostgreSQL: denial of service (PGSQL-31) ---------------------------------------------------------------
  { id: 'sqli.pg-dos', s: 4, l: 1, lits: ['repeat', 'lpad', 'rpad', 'recursive', 'cross join', 'lock table', 'lock ', "~"],
    d: 'query shape built to exhaust the database: huge strings, recursion, cross joins, table locks',
    re: /(?<![.\w$])repeat\s?\(\s?(?:e?'[^']{0,64}'|[\w.]{1,40}(?:\([^()]{0,40}\))?)\s?,\s?(?:\d{6,12}|\d{1,6}\s?\*\s?\d{3,9}|\d{1,3}e\d)|\b[lr]pad\s?\([^)]{0,64},\s?\d{7,12}\b|\bwith\srecursive\s[\w"]{1,64}\s?(?:\([^)]{0,80}\)\s?)?as\s?(?:not\smaterialized\s?|materialized\s?)?\(|\bcross\sjoin\b[^;]{0,80}?\bcross\sjoin\b|\bcross\sjoin\s(?:lateral\s)?(?:generate_series|pg_|information_schema|\(\s?select)|\block\s(?:table\s)?(?:only\s)?[\w."]{1,64}(?:\s?,\s?[\w."]{1,64}){0,8}\sin\s(?:access\s(?:share|exclusive)|row\s(?:share|exclusive)|share(?:\supdate\sexclusive|\srow\sexclusive)?|exclusive)\smode\b|~\*?\s?'\^?\(+[^'()]{1,12}[+*]\)[+*{]/ },

  // ---- clause positions (PGSQL-32) ----------------------------------------------------------------------------
  { id: 'sqli.clause-inject', s: 5, l: 1, lits: ['returning', 'on conflict', 'limit', 'offset', ' by ', 'fetch first', 'having'],
    d: 'payload shaped for an ORDER BY, LIMIT, RETURNING or ON CONFLICT position',
    re: /\breturning\s(?:\*|\(?\s?select\b|[\w.]{0,40}(?:password|passwd|pwd|secret|token|api_?key|hash|salt|ssn|card_?number|cvv|balance)\w{0,24}\s?(?:--|#|;|,|$|into\b))|(?:['")]|\d)\s?\)?\sreturning\s[\w."]{1,64}(?:\s?,\s?[\w."*]{1,64}){0,16}\s?(?:--|#|;|\/\*)|\bon\sconflict\b[^;]{0,80}?\bdo\s(?:nothing\b|update\sset\b)|\b(?:limit|offset|returning|by|asc|desc|first|last|all)\s?,?\s?\(\s?select\s(?:\*|\d{1,9}\s?(?:\)|,|from\b|union\b|--)|null\b|count\s?\(|case\swhen\b|[\w.]{1,40}\()|\bgroup\sby\s[\w.",\s]{1,64}?\shaving\s[\w.('"]|\bfetch\s(?:first|next)\s\(\s?select\b/ },

  { id: 'sqli.subquery-value', s: 4, l: 1, lits: ['select'],
    d: 'value that is a parenthesised sub-select',
    re: /^\s?\(\s?select\s(?:\*|-?\d|null\b|case\b|['"]|[\w.]{1,40}\()/ },

  { id: 'sqli.clause-tail', s: 2, l: 1, lits: ['limit', 'offset', 'asc', 'desc', 'nulls'],
    d: 'sort or limit clause closed by a comment',
    re: /\b(?:limit\s(?:\d{1,9}|all)|offset\s\d{1,9}|asc|desc|nulls\s(?:first|last))\s?(?:--|#|\/\*|;\s?$)|^\s?[\w."]{1,64}(?:\s(?:asc|desc))?\slimit\s\d{1,9}\soffset\s\d{1,9}\s?$/ },

  { id: 'sqli.set-clause', s: 4, l: 1, lits: Q, and: ['where', '--', '#', '/*'],
    d: 'quote break-out that adds a column assignment to an UPDATE',
    re: /['"]\s?,\s?[\w."]{1,64}\s?=\s?(?:'[^']{0,64}'|-?\d{1,16}|true|false|null|\(\s?select\b[^;]{0,120}?\))\s?(?:where\b|--|#|\/\*|,\s?[\w."]{1,64}\s?=\s?(?:'[^']{0,64}'|-?\d{1,16})\s?(?:where\b|--|#|\/\*))/ },

  { id: 'sqli.num-comment-end', s: 2, l: 1, lits: ['--', '#', '/*'],
    d: 'number followed by nothing but a comment marker',
    re: /^\s?-?\d{1,16}\s?\)*\s?(?:--|#|\/\*)\s?-?\s?$/ },

  // ---- attack tools (PGSQL-35) --------------------------------------------------------------------------------
  // sqlmap opens with ten characters drawn from ( ) ' " , . to see whether the page breaks.
  { id: 'sqli.tool-probe', s: 4, l: 1, lits: ["'"], and: ['"'],
    d: 'quote and parenthesis burst sent by an injection scanner',
    re: /[()'".,]{10}/,
    post: (m) => m[0].indexOf("'") !== -1 && m[0].indexOf('"') !== -1 && (m[0].indexOf('(') !== -1 || m[0].indexOf(')') !== -1) },

  // ---- statement fragments (need a second signal) --------------------------------------------------------
  { id: 'sqli.statement', s: 3, l: 1,
    lits: ['insert into', 'delete from', 'update ', 'drop ', 'truncate ', 'alter table', 'create ', 'having ', 'limit ', 'from dual', ' where '],
    d: 'SQL statement fragment',
    re: new RegExp('\\b(?:insert\\sinto\\s' + IDENT + '\\s?(?:\\(|values\\b|select\\b)' +
      '|delete\\sfrom\\s' + IDENT + '\\s?(?:where\\b|;|$)' +
      '|update\\s' + IDENT + '\\sset\\s' + IDENT + '\\s?=' +
      '|drop\\s(?:table|database|schema|view|index)\\s(?:if\\sexists\\s)?' + IDENT +
      '|truncate\\stable\\s' + IDENT + '|truncate\\s(?:only\\s)?' + IDENT + '\\s?(?:;|cascade\\b|restart\\sidentity\\b)' +
      '|alter\\stable\\s' + IDENT + '\\s(?:add|drop|modify|rename)\\b' +
      '|create\\s(?:table|database|user|function|procedure|trigger|view|extension)\\s' + IDENT +
      '|having\\s\\d{1,6}\\s?=\\s?\\d{1,6}|limit\\s\\d{1,6}\\s?,\\s?\\d{1,6}|limit\\s\\d{1,6}\\soffset\\s\\d' +
      '|from\\s' + IDENT + '\\swhere\\s' + IDENT + '\\s?(?:=|like\\b|in\\b|is\\b|<|>))') },

  // ---- NoSQL ----------------------------------------------------------------------------------------------
  { id: 'nosql.operator-key', s: 5, l: 1, w: LOC.NAME, lits: ['$'],
    d: 'MongoDB operator supplied as a key',
    re: /^\$(?:where|ne|gt|gte|lt|lte|in|nin|regex|exists|or|and|nor|not|expr|function|accumulator|elemmatch|all|size|mod|jsonschema|eq|set|unset|inc|push|pull|addtoset|rename|lookup|merge|out|group|match|unionwith|graphlookup|setoninsert|currentdate|pullall|options)$/ },

  { id: 'nosql.operator-object', s: 4, l: 1, w: LOC.ALL & ~LOC.NAME, lits: ['$where', '$ne', '$gt', '$lt', '$regex', '$nin', '$in', '$exists', '$or', '$and', '$expr', '$function'],
    d: 'MongoDB operator object inside a value',
    re: /\{\s?['"]?\$(?:where|ne|gt|gte|lt|lte|regex|nin|in|exists|or|and|nor|not|expr|function)['"]?\s?:/ },

  { id: 'nosql.bracket-operator', s: 5, l: 1, lits: ['[$'],
    d: 'MongoDB operator in bracket notation',
    re: /\[\s?\$(?:where|ne|gt|gte|lt|lte|in|nin|regex|exists|or|and|nor|not|expr|function|elemmatch|all|size|mod|eq|options)\s?\]/ },

  { id: 'nosql.js', s: 4, l: 1, lits: ['this.', 'return', 'db.', 'sleep(', '==', 'tojson', 'printjson'],
    d: 'server-side JavaScript in a NoSQL query',
    re: /\bthis\.[a-z_]\w{0,40}\s?(?:===?\s?['"\d]|!==?\s?['"\d]|\.match\s?\()|;\s?return\s(?:true|!0|1)\s?;?|\bfunction\s?\(\s?\)\s?\{\s?return\b|\bdb\.\w{1,64}\.(?:find|findone|insert|update|remove|drop|aggregate|mapreduce|count)\s?\(|\bsleep\s?\(\s?\d{4,8}\s?\)|['"]\s?(?:\|\||&&)\s?['"]?\w{1,32}['"]?\s?==\s?['"]?\w|\b(?:tojson|printjson)\s?\(/ },

  // ---- weak evidence, paranoid only (level 3) ----------------------------------------------------------------
  // Shapes that are unmistakable in a parameter but appear in ordinary prose often enough that they
  // cannot be trusted on their own. Most are anchored to the whole value for that reason.
  { id: 'sqli.arith-tautology', s: 3, l: 3, lits: ['or', 'and', 'xor', '||', '&&'], and: ['=', '<', '>'],
    d: 'numeric value joined to an arithmetic always-true test',
    re: /^\s?['"`]?\s?\(*\s?-?\d{1,9}\s?['"`]?\s?\)*\s?(?:or|and|xor|\|\||&&)\s?\(*\s?-?\d{1,9}(?:\s?[-+*\/%]\s?-?\d{1,9}){1,8}\s?(?:<=>|<>|!=|[=<>])\s?-?\d{1,9}\s?\)*\s?(?:--|#|\/\*|;)?\s?$/ },

  { id: 'sqli.empty-string-op', s: 3, l: 3, lits: Q,
    d: 'login bypass built from empty string literals',
    re: /^\s?['"`]\s?(?:<=>|<>|!=|or|and|xor|like|div|mod|[-+*\/%=&|^]{1,2})\s?['"`]{2}\s?(?:<=>|<>|!=|or|and|xor|like|[-+*\/%=&|^]{1,2})?\s?['"`]?\s?$/ },

  { id: 'sqli.rare-func', s: 3, l: 3,
    lits: ['make_set(', 'make_set (', 'export_set(', 'export_set (', 'elt(', 'elt (', 'find_in_set(', 'bit_count(', 'conv(', 'soundex(', 'last_insert_id(', 'row_count(', 'connection_id(', 'sys_guid(', 'pg_backend_pid(', 'uuid_short(', 'current_role'],
    d: 'uncommon database function used to probe a query',
    re: /\b(?:make_set|export_set|elt|find_in_set|bit_count|conv|soundex|last_insert_id|row_count|connection_id|sys_guid|pg_backend_pid|uuid_short)\s?\(\s?(?:\)|-?\d|['"`]|@|select\b|[\w.]{1,40}\s?[=<>(,])|\bcurrent_role\b/ },

  { id: 'sqli.bool-func', s: 3, l: 3, lits: ['or', 'and', 'xor', '||', '&&'], and: ['('],
    d: 'boolean operator applied to a database function',
    re: /(?:^|[\s\d'"`)\]])(?:or|and|xor|\|\||&&)\s?\(*\s?(?:sleep|benchmark|pg_sleep|waitfor|substring|substr|mid|ascii|ord|updatexml|extractvalue|make_set|export_set|elt|unhex|load_file|database|concat(?:_ws)?|group_concat|char_length|hex|md5|sha1)\s?\(/ },

  { id: 'nosql.operator-value', s: 3, l: 3, w: LOC.ALL & ~LOC.HEADER & ~LOC.COOKIE,
    lits: ['$where', '$ne', '$gt', '$gte', '$lt', '$lte', '$nin', '$regex', '$exists', '$expr', '$function', '$elemmatch', '$jsonschema', '$accumulator'],
    d: 'MongoDB operator used as a parameter or value',
    re: /(?:^|[\s&?,;.\[\{"'])\$(?:where|ne|gte?|lte?|nin|regex|exists|expr|function|elemmatch|jsonschema|accumulator)\b['"`]?\s?(?:[:=\]]|$)/ }
];
