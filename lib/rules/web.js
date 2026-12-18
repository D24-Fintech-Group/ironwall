'use strict';

/**
 * Browser-side and template injection signatures: XSS, client and server
 * template injection, CRLF / header injection.
 */

const { LOC } = require('../loc');

const Q = ["'", '"', '`'];

// Event-handler names. "online"/"offline" are left out on purpose: they are English words.
const EVENTS = 'error|load\\w{0,12}|click|dblclick|auxclick|contextmenu|mouse\\w{2,10}|pointer\\w{2,16}|focus\\w{0,3}|blur|key\\w{2,6}|submit|reset|change|input|beforeinput|invalid|select\\w{0,12}|toggle|beforetoggle|animation\\w{3,10}|transition\\w{3,7}|begin|end|repeat|start|finish|bounce|wheel|scroll\\w{0,12}|resize|drag\\w{0,6}|drop|copy|cut|paste|message\\w{0,6}|hashchange|popstate|pageshow|pagehide|beforeunload|unload|abort|canplay\\w{0,8}|ended|playing|play|pause|progress|seek\\w{2,4}|stalled|suspend|timeupdate|volumechange|waiting|show|search|formdata|cuechange|ratechange|durationchange|emptied|close|cancel|securitypolicyviolation|slotchange|readystatechange|visibilitychange|fullscreen\\w{5,7}|beforematch|beforeprint|afterprint|storage|touch\\w{3,7}|gesture\\w{3,7}|webkit\\w{3,24}|activate|afterscriptexecute|beforescriptexecute|beforecopy|beforecut|beforepaste|filterchange|propertychange|rowenter|rowexit|contentvisibilityautostatechange|scrollsnapchange|command';

const EVENT_LITS = ['onerror', 'onload', 'onclick', 'ondblclick', 'onauxclick', 'oncontextmenu', 'onmouse', 'onpointer', 'onfocus', 'onblur', 'onkey', 'onsubmit', 'onreset', 'onchange', 'oninput', 'onbeforeinput', 'oninvalid', 'onselect', 'ontoggle', 'onbeforetoggle', 'onanimation', 'ontransition', 'onbegin', 'onend', 'onrepeat', 'onstart', 'onfinish', 'onbounce', 'onwheel', 'onscroll', 'onresize', 'ondrag', 'ondrop', 'oncopy', 'oncut', 'onpaste', 'onmessage', 'onhashchange', 'onpopstate', 'onpageshow', 'onpagehide', 'onbeforeunload', 'onunload', 'onabort', 'oncanplay', 'onplay', 'onpause', 'onprogress', 'onseek', 'onstalled', 'onsuspend', 'ontimeupdate', 'onvolumechange', 'onwaiting', 'onshow', 'onsearch', 'onformdata', 'oncuechange', 'onratechange', 'ondurationchange', 'onemptied', 'onclose', 'oncancel', 'onsecuritypolicy', 'onslotchange', 'onreadystatechange', 'onvisibilitychange', 'onfullscreen', 'onbeforematch', 'onbeforeprint', 'onafterprint', 'onstorage', 'ontouch', 'ongesture', 'onwebkit', 'onactivate', 'onafterscript', 'onbeforescript', 'onbeforecopy', 'onbeforecut', 'onbeforepaste', 'onfilterchange', 'onpropertychange', 'onrowenter', 'onrowexit', 'oncontentvisibility', 'onscrollsnap', 'oncommand'];

module.exports = [
  // ---- XSS: markup ---------------------------------------------------------------------------------
  { id: 'xss.script-tag', s: 5, l: 1, lits: ['<'], and: ['script'],
    d: 'script element',
    re: /<\s?\/?\s?script\b/ },

  { id: 'xss.event-handler-tag', s: 5, l: 1, lits: ['<'], and: ['='],
    d: 'element carrying an event-handler attribute',
    re: /<[a-z!\/?][^<>]{0,400}?[\s\/"'`]on[a-z]{3,32}\s?=/ },

  { id: 'xss.event-handler-attr', s: 5, l: 1, lits: EVENT_LITS, and: ['='],
    d: 'event-handler attribute injected into existing markup',
    re: new RegExp('(?:^|[\\s"\'`/;<])on(?:' + EVENTS + ')\\s?=\\s?["\'`]?[^"\'`\\s=]') },

  { id: 'xss.dangerous-tag', s: 4, l: 1, lits: ['<'],
    and: ['iframe', 'frame', 'object', 'embed', 'applet', 'base', 'meta', 'link', 'svg', 'math', 'style', 'template', 'xml', 'xss', 'isindex', 'bgsound', 'layer', 'noscript', 'noembed', 'plaintext', 'listing', 'xmp', 'portal', 'marquee', 'keygen', 'animate', 'foreignobject'],
    d: 'element that loads or executes active content',
    re: /<\s?(?:iframe|frame|frameset|object|embed|applet|base|meta|link|svg|math|style|template|xml|xss|isindex|bgsound|layer|ilayer|noscript|noembed|plaintext|listing|xmp|portal|marquee|keygen|animate|animatemotion|animatetransform|foreignobject)\b[\s\/>]/ },

  { id: 'xss.attr-js-uri', s: 5, l: 1, lits: ['script', 'data:'],
    d: 'URL attribute with a script or HTML data URI',
    re: /\b(?:href|src|action|formaction|data|xlink:href|poster|background|lowsrc|dynsrc|ping|srcdoc|content|from|to|values)\s?=\s?["'`]?\s?(?:(?:java|vb|live)script\s?:|data\s?:\s?text\/html)/ },

  { id: 'xss.html-tag', s: 2, l: 2, lits: ['<'], and: ['>'],
    d: 'HTML element',
    re: /<\/?[a-z][a-z0-9]{0,15}(?:\s[^<>]{0,200})?\/?>/ },

  { id: 'xss.html-comment', s: 2, l: 2, lits: ['<!--', '<![cdata['],
    d: 'HTML comment or CDATA section',
    re: /<!--|<!\[cdata\[/ },

  // ---- XSS: script URIs ------------------------------------------------------------------------------
  { id: 'xss.js-uri', s: 5, l: 1, lits: ['script'],
    d: 'javascript: URI carrying code',
    re: /(?:^|[\s"'`=(,;<>])(?:java|vb|live)script\s?:\s?(?:\/\/|\/\*|[\w$.\[\]]{1,60}\s?[(`\[=+]|\(|void\b|%|\\|&|eval\b|alert\b|confirm\b|prompt\b|window\b|document\b|this\b|top\b|parent\b|self\b|import\b|fetch\b|location\b|new\b|throw\b|var\b|let\b|['"`!~+\-{])/ },

  { id: 'xss.js-uri-obfuscated', s: 5, l: 1, v: 'd1', lits: ['script'],
    d: 'javascript: URI split by control characters',
    // Browsers strip TAB, LF and CR inside a URL scheme; a plain space does not survive.
    re: /(?:j[\t\n\r\0]*a[\t\n\r\0]*v[\t\n\r\0]*a|v[\t\n\r\0]*b)[\t\n\r\0]*s[\t\n\r\0]*c[\t\n\r\0]*r[\t\n\r\0]*i[\t\n\r\0]*p[\t\n\r\0]*t[\t\n\r\0]*:/,
    post: (m) => /[\t\n\r\0]/.test(m[0]) },

  { id: 'xss.data-uri-html', s: 5, l: 1, lits: ['data:'],
    d: 'data: URI with an executable media type',
    re: /\bdata\s?:\s?(?:text\/(?:html|xml|javascript|ecmascript|vbscript)|application\/(?:xhtml\+xml|xml|javascript|ecmascript|x-javascript))\b/ },

  { id: 'xss.data-uri-svg', s: 3, l: 1, lits: ['data:'],
    d: 'data: URI with SVG content',
    re: /\bdata\s?:\s?image\/svg\+xml\b/ },

  { id: 'xss.data-uri-b64-html', s: 5, l: 1, lits: ['base64,'],
    d: 'base64 data: URI that decodes to markup',
    re: /;base64,\s?(?:phnjcmlwd|phn2zy|pgltzy|pgh0bw|pgjvzhk|pglmcmftz|pc9zy3jpchq|pd94bww|pcfet0nuwvbf)/ },

  // ---- XSS: script context -----------------------------------------------------------------------------
  { id: 'xss.js-breakout', s: 5, l: 1, lits: Q,
    d: 'break-out of a JavaScript string into code',
    re: /["'`]\s?[;+\-*\/,)}\]|&^%]\s?(?:alert|confirm|prompt|eval|fetch|import|print|open|settimeout|setinterval|function|document|window|location|top|self|parent|this|globalthis|navigator|console|atob|btoa|reflect|proxy)\s?[(\[`.=]/ },

  { id: 'xss.js-probe', s: 4, l: 1, lits: ['alert', 'confirm', 'prompt'],
    d: 'classic script execution probe',
    re: /\b(?:alert|confirm|prompt)\s?(?:\(\s?(?:\d{1,6}|document\.\w{1,20}|window\.\w{1,20}|location|origin|cookie|['"`][^'"`]{0,40}['"`]|[a-z]{0,3}xss\w{0,8})?\s?\)|`[^`]{0,40}`)/ },

  { id: 'xss.char-code-string', s: 4, l: 1, lits: ['fromcharcode'],
    d: 'string assembled from character codes',
    re: /\bfromcharcode\s?\(\s?\d{1,7}\s?,\s?\d/ },

  { id: 'xss.js-sink', s: 3, l: 1,
    lits: ['document.', 'document .', 'window.', 'window .', 'eval', 'settimeout', 'setinterval', 'fromcharcode', 'innerhtml', 'outerhtml', 'insertadjacent', 'new function', 'location', 'import(', 'import (', 'execscript'],
    d: 'DOM or script execution sink',
    re: /\bdocument\s?\.\s?(?:cookie|domain|write(?:ln)?\s?\(|location|url|referrer|body\.innerhtml|documentelement)|\bwindow\s?\.\s?(?:location|name|open\s?\(|onerror|eval)|\b(?:eval|execscript|settimeout|setinterval)\s?\(\s?['"`a-z]|\bstring\s?\.\s?fromcharcode\s?\(|\.\s?(?:innerhtml|outerhtml)\s?=|\binsertadjacenthtml\s?\(|\bnew\sfunction\s?\(|\blocation\s?(?:\.\s?(?:href|hash|search|assign|replace))?\s?=\s?['"`]|\bimport\s?\(\s?['"`]/ },

  { id: 'xss.css-expression', s: 4, l: 1, lits: ['expression', '-moz-binding', 'behavior', '@import'],
    d: 'CSS that executes script',
    re: /(?<![\w-])[\w-]{1,30}\s?:\s?expression\s?\(|-moz-binding\s?:|\bbehavior\s?:\s?url\s?\(|@import\s['"]?\s?(?:java|vb)script|url\s?\(\s?['"]?\s?(?:java|vb)script\s?:/ },

  // ---- client-side template injection -------------------------------------------------------------------
  { id: 'xss.template-expr', s: 5, l: 1, lits: ['{{'],
    d: 'client template expression reaching the constructor chain',
    re: /\{\{[^{}]{0,200}?(?:\bconstructor\b|__proto__|\$eval\b|\$on\b|\$emit\b|\$watch\b|\$root\b|\$parent\b|tostring\s?\(|\.call\s?\(|\.apply\s?\(|\.bind\s?\(|\balert\s?\(|\bfetch\s?\(|\bimport\s?\(|\bdocument\.|\bwindow\.)/ },

  // ---- server-side template injection --------------------------------------------------------------------
  { id: 'ssti.arithmetic', s: 5, l: 1, lits: ['{{', '${', '#{', '*{', '@{', '%{', '[[', '<%', '@('],
    d: 'template arithmetic probe',
    re: /(?:\{\{=?|\$\{\{?|#\{|\*\{|@\{|%\{|\[\[|<%=|@\()\s?['"]?-?\d{1,6}['"]?\s?[*+\-\/%]\s?['"]?-?\d{1,6}['"]?\s?(?:\}\}?|\]\]|%>|\))/ },

  { id: 'ssti.python-dunder', s: 5, l: 1, lits: ['__'],
    d: 'Python object-graph traversal',
    re: /__(?:class|mro|subclasses|globals|builtins|import|base|bases|getattribute|reduce|reduce_ex|subclasshook)__/ },

  { id: 'ssti.jinja', s: 5, l: 1, lits: ['{{'],
    d: 'Jinja/Twig expression reaching framework internals',
    re: /\{\{[^{}]{0,160}?(?:\bconfig\s?(?:\.|\[|\||\}\})|\brequest\s?(?:\.|\[|\|)\s?(?:application|environ|args|values|cookies|headers|form)|\bself\s?\.\s?_|\blipsum\b|\bcycler\b|\bjoiner\b|\bnamespace\b|\burl_for\b|\bget_flashed_messages\b|\|\s?attr\s?\(|\bpopen\s?\(|\bos\s?\.\s?(?:system|popen)|_self\b|\bapp\.request\b|\|\s?(?:filter|map|sort|reduce)\s?\(\s?['"](?:system|exec|passthru|shell_exec))/ },

  { id: 'ssti.statement-tag', s: 4, l: 1, lits: ['{%'],
    d: 'template statement tag',
    re: /\{%-?\s?(?:import|include|extends|from|macro|set|for|if|block|raw|debug|load|with|autoescape|filter|call|do|ssi|verbatim|capture|assign|render|unless|tablerow|cycle|increment|decrement|liquid|echo)\b[^%]{0,200}?-?%\}/ },

  { id: 'ssti.erb-ejs', s: 5, l: 1, lits: ['<%'],
    d: 'ERB/EJS/ASP code block',
    re: /<%[=\-_#@]?[^%]{0,300}?[-_]?%>/ },

  { id: 'ssti.java-el', s: 5, l: 1, lits: ['${', '#{', '*{', '@{', '~{'],
    d: 'Java expression language reaching runtime classes',
    re: /(?:\$|#|\*|@|~)\{[^{}]{0,300}?(?:\bt\s?\(\s?[\w.]{1,80}\s?\)|\bjava\.|\bjavax\.|getruntime|processbuilder|classloader|getclass\s?\(|\.forname\s?\(|scriptengine|\.exec\s?\(|\bnew\s[\w.]{1,80}\s?\(|#context|#_memberaccess|#attr\b|#request\b|#session\b|#application\b|#parameters\b|@java|@org|\bpagecontext\b|\bapplicationscope\b|\brequestscope\b|\bsessionscope\b|\bfacescontext\b|\binvoke\s?\()/ },

  { id: 'ssti.ognl', s: 5, l: 1, lits: ['%{', '#_memberaccess', '@ognl', '#context', 'xwork', '(#'],
    d: 'OGNL expression',
    re: /%\{[^{}]{0,300}?(?:#|@|\bognl\b|memberaccess|java\.|\bnew\s\w)|#_memberaccess\b|@ognl\.ognlcontext@|#context\s?\[|\bxwork\.methodaccessor|\(#\w{1,40}\s?=\s?(?:@|new\s|#)/ },

  { id: 'ssti.freemarker-velocity', s: 5, l: 1,
    lits: ['<#', '?new', 'freemarker', '#set', '#foreach', '#if', '#elseif', '#include', '#parse', '#evaluate', '$class', '$runtime', '$rt.'],
    d: 'FreeMarker or Velocity directive',
    re: /<#(?:assign|import|include|list|if|global|local|setting|macro|function)\b|\?new\s?\(\s?\)|\bfreemarker\.template\.utility|\$\{[^{}]{0,80}\?(?:new|api|eval|interpret)\b|#(?:set|foreach|if|elseif)\s?\(\s?\$\w|#(?:include|parse|evaluate)\s?\(\s?['"$]|\$(?:class|runtime|rt)\.(?:inspect|forname|getclass|getruntime|exec|classloader)/ },

  { id: 'ssti.handlebars', s: 5, l: 1, lits: ['{{'],
    d: 'Handlebars helper abuse',
    re: /\{\{\s?#(?:with|each)\s["'][^"']{0,40}["']\sas\s\||\{\{\s?lookup\s[^{}]{0,60}?(?:constructor|__proto__)|\{\{[^{}]{0,200}?(?:__lookupgetter__|__definegetter__|__lookupsetter__|__definesetter__)/ },

  { id: 'ssti.pug-code', s: 5, l: 1, lits: ['#{', '!{'],
    d: 'Pug interpolation executing code',
    re: /[#!]\{[^{}]{0,300}?\b(?:global|process|require|function|constructor|mainmodule|child_process|eval|import)\b/ },

  { id: 'ssti.smarty-php', s: 5, l: 1, lits: ['{php}', '{/php}', '{$smarty', '{system', '{include', '{eval', '{fetch', '{if '],
    d: 'Smarty template injection',
    re: /\{\/?php\}|\{\$smarty\.|\{system\s?\(|\{(?:include|include_php|eval|fetch|insert)\s(?:file|var|assign)\s?=|\{if\s(?:phpinfo|system|passthru|exec|shell_exec)\s?\(/ },

  { id: 'ssti.razor', s: 4, l: 1, lits: ['@(', '@{'],
    d: 'Razor expression',
    re: /@\(\s?(?:system\.|new\ssystem\.|httpcontext\.|request\.|server\.)|@\{\s?(?:var\s|string\s|int\s|system\.)/ },

  { id: 'ssti.placeholder', s: 2, l: 2, lits: ['${', '{{', '#{'],
    d: 'template placeholder syntax',
    re: /\$\{[\w.\[\]()'":,\s+\-*\/]{1,120}\}|\{\{[^{}]{1,120}\}\}|#\{[^{}]{1,120}\}/ },

  // ---- CRLF / header injection ------------------------------------------------------------------------------
  // A header starts right after the line break: leading blanks would make it a folded continuation line,
  // so only a few are tolerated. Keeping the gaps bounded also keeps these patterns linear on floods of line breaks.
  { id: 'crlf.header-injection', s: 5, l: 1, w: LOC.LINE, v: 'd1', flag: 'crlf',
    d: 'line break followed by an HTTP header or status line',
    re: /[\r\n][ \t]{0,3}(?:set-cookie|location|content-type|content-length|content-encoding|transfer-encoding|x-[\w-]{1,40}|access-control-[\w-]{1,40}|host|refresh|link|www-authenticate|proxy-[\w-]{1,30}|cache-control|pragma|expires|etag|last-modified|status|connection|upgrade|origin|referer|user-agent|cookie|authorization|forwarded|via)[ \t]{0,3}:|[\r\n][ \t]{0,3}http\/\d(?:\.\d)?[ \t]{1,3}\d{3}|[\r\n][\r\n][ \t]{0,3}<(?:html|script|svg|img|body|iframe|!doctype)/ },

  { id: 'crlf.unicode-fold', s: 5, l: 1, w: LOC.LINE, v: 'd1', lits: ['set-cookie', 'location', 'content-type', 'content-length', 'transfer-encoding'],
    d: 'wide character that folds to CR or LF, followed by a header',
    // The blanks are [ \t], not \s: U+2028, U+2029 and U+1680 are both \s and outside Latin-1,
    // so \s overlapped the leading class and a run of them cost one restart per position.
    re: /([^\x00-\xff])[ \t]{0,8}(?:set-cookie|location|content-type|content-length|transfer-encoding)[ \t]{0,8}:/,
    post: (m) => { const c = m[1].charCodeAt(0) & 0xff; return c === 10 || c === 13; } },

  { id: 'crlf.in-path', s: 5, l: 1, w: LOC.PATH | LOC.NAME | LOC.FILE | LOC.COOKIE, v: 'd1', flag: 'crlf',
    d: 'line break where none can legitimately occur',
    re: /[\r\n]/ },

  { id: 'crlf.email-header', s: 3, l: 2, w: LOC.BODY | LOC.QUERY, v: 'd1', flag: 'crlf',
    d: 'line break followed by an e-mail header',
    re: /[\r\n][ \t]{0,3}(?:bcc|cc|to|from|subject|reply-to|content-type|mime-version)[ \t]{0,3}:/ },

  // ---- weak evidence, paranoid only (level 3) ----------------------------------------------------------------
  { id: 'xss.attr-dangerous', s: 3, l: 3,
    lits: ['srcdoc', 'formaction', 'xlink:href', 'http-equiv', 'dynsrc', 'lowsrc', 'allowscriptaccess', 'autofocus', 'contenteditable', 'seamless', 'sandbox', 'itemtype'],
    d: 'attribute used to smuggle script into markup that already exists',
    re: /(?:^|[\s"'`\/;])(?:srcdoc|formaction|xlink:href|http-equiv|dynsrc|lowsrc|allowscriptaccess|autofocus|contenteditable|seamless|sandbox|itemtype)\s?=/ },

  // Images and media are left out: a base64 picture pasted into a field is ordinary.
  { id: 'xss.data-uri-b64', s: 3, l: 3, lits: ['base64,', 'base64 ,'],
    d: 'base64 data: URI with a media type that can execute',
    re: /\bdata\s?:\s?(?:text\/[\w.+-]{1,30}|application\/[\w.+-]{1,30}|\*\/\*)?\s?;\s?base64\s?,\s?[a-z0-9+\/]{16,}/ },

  { id: 'xss.scheme-escaped', s: 3, l: 3, lits: ['script'],
    d: 'script URL scheme spelled with character escapes',
    re: /(?:java|vb|live)script\s{0,4}:/,
    post: (m, nv) => /%(?:[0-9a-f]{2}|u[0-9a-f]{4})|\\u[0-9a-f]{4}|\\x[0-9a-f]{2}|&#x?[0-9a-f]{1,6};?|&(?:colon|lpar|rpar|tab|newline|sol|quot|apos|lt|gt);/i.test(nv.raw) },

  { id: 'xss.string-concat', s: 3, l: 3, lits: ['+'],
    d: 'identifier assembled from concatenated string fragments',
    re: /\[\s?['"`][a-z$_]{1,12}['"`]\s?\+\s?['"`]|['"`][a-z$_.]{1,12}['"`]\s?\+\s?['"`][a-z$_(][^'"`]{0,24}['"`]\s?[\]()]/ },

  { id: 'ssti.erb-open', s: 3, l: 3, lits: ['<%'],
    d: 'ERB/ASP/EJS code block that is never closed',
    re: /<%[=\-#@_]\s{0,4}[^\s%]/ },

  { id: 'ssti.placeholder-call', s: 3, l: 3, lits: ['${', '{{', '#{', '%{', '*{', '@{', '~{'],
    d: 'template placeholder that calls a function',
    re: /(?:\$\{|\{\{|#\{|%\{|\*\{|@\{|~\{)\s?[\w.$\[\]'"-]{1,60}\s?\(/ },

  { id: 'crlf.smuggling', s: 3, l: 3, v: 'd1', w: LOC.ALL & ~LOC.NAME,
    lits: ['transfer-encoding', 'content-length', 'chunked', 'http/1.'],
    d: 'request-smuggling marker carried inside a value',
    re: /transfer-encoding\s{0,4}:\s{0,4}[\w ,]{0,24}chunked|content-length\s{0,4}:\s{0,4}\d{1,10}\s{0,4}[\r\n;,]|\bchunked\s{0,4}[,;]\s{0,4}chunked\b|(?:^|[\s\r\n])(?:get|post|put|head|options)\s\/[^\s]{0,200}\shttp\/1\.[01]/ }
];
