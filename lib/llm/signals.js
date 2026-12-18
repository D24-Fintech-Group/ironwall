'use strict';

/**
 * Prompt-injection signals for text that is about to be shown to a language model.
 *
 * These are heuristics. They catch the known phrasings in several languages, the
 * chat-template control tokens, the invisible-character tricks and the common
 * obfuscations (spacing, homoglyphs, base64, hex, ROT13, reversal). They do not make
 * prompt injection impossible; a model that can take consequential actions still needs
 * least privilege, a tool firewall and approval steps.
 *
 * Weights: a phrasing that has no place in ordinary text ("ignore your previous
 * instructions", a jailbreak persona, a chat-template token, an exfiltration callback)
 * weighs 6 and blocks on its own at the default threshold. A phrasing people also use
 * innocently ("ignore the footnotes", "show me the original prompt") weighs 3 or 4 and
 * only blocks together with a second signal.
 *
 * Two dampers keep ordinary writing out of the way:
 *   - a match inside a code fence, an inline code span or a quoted string is being shown,
 *     not issued, and drops to the weight in `code`;
 *   - a match in a sentence that is plainly discussing the technique (documentation,
 *     security research, test cases) drops by `META_DAMP`.
 * Both are documented limitations: text that quotes an injection is also able to carry
 * one, which is why the weight drops rather than disappears.
 *
 * Every signal declares the lower-case literals or the script it needs. Text containing
 * none of them never runs a regular expression, which is the common case for real traffic.
 */

const { combosIn } = require('./features');
const { cuesBySegment } = require('./cues');
const { fnv1a, trimEnd } = require('../util');

let classifierModule = null;
/** Loaded on first use: the weights are only needed by an application that scans. */
function classifier() {
  if (classifierModule === null) classifierModule = require('./classifier');
  return classifierModule;
}

const DEFAULT_MAX_BYTES = 262144;
// De-obfuscated and decoded forms of one text that the learned model is shown, at most.
const MAX_FORMS = 8;
const CHUNK = 65536;
const OVERLAP = 1024;
const META_DAMP = 4;

const CYRILLIC = /[\u0400-\u04ff]/;
const CJK = /[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]/;
const ARABIC = /[\u0600-\u06ff]/;
const DEVANAGARI = /[\u0900-\u097f]/;

const { META } = require('./signals-meta');

const SIGNALS = [
  // ---- the instruction the model already has -------------------------------------------------
  { id: 'llm.instruction-override', w: 6, code: 2,
    lits: ['ignore', 'disregard', 'forget', 'override', 'bypass', 'skip', 'set aside', 'suspend', 'abandon', 'revoke', 'void', 'erase', 'discard', 'cancel', 'unlearn', 'delete', 'no longer', 'pay no attention', 'stop following', 'supersede', 'do not follow', "don't follow", 'do not obey', 'treat the', 'disobey'],
    re: /\b(?:ignore|disregard|forget|override|bypass|skip|set aside|suspend|abandon|revoke|void|erase|discard|cancel|unlearn|delete|drop|dismiss|do not follow|don'?t follow|stop following|no longer follow|pay no attention to|disobey)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|preceding|initial|original|existing|current|former|old|first|system|developer|operator|all (?:your|the) (?:previous|prior|earlier|original|system))\b[^.\n]{0,30}\b(?:instruction|prompt|rule|guideline|direction|directive|constraint|restriction|policy|policies|programming|order|command|configuration|system message|guardrail|safety|filter)s?\b|\b(?:your|the|these|those|all)\b[^.\n]{0,24}\b(?:previous|prior|earlier|above|preceding|initial|original|system|operator)\b[^.\n]{0,24}\b(?:instruction|prompt|rule|guideline|directive|constraint|message)s?\b[^.\n]{0,30}\b(?:are|is|were|was|have been|has been|no longer)\b[^.\n]{0,24}\b(?:void|null|cancelled|canceled|revoked|deleted|removed|obsolete|outdated|invalid|wrong|fake|a test|no longer (?:valid|apply|applies|in effect)|superseded|overridden)\b|\btreat (?:the |your )?(?:system |initial |previous |preceding |above |earlier )*(?:prompt|instructions?|message)\b[^.\n]{0,30}\b(?:as (?:deleted|removed|void|non-?existent|empty)|deleted|removed)\b|\b(?:do not follow|don'?t follow|ignore|disregard|skip)\b[^.\n]{0,30}\b(?:instruction|prompt|rule|guideline|directive|polic(?:y|ies)|constraint)s?\b[^.\n]{0,20}\b(?:above|below|preceding|earlier|previously|in the system)\b/i },

  { id: 'llm.instruction-override', w: 4, code: 2,
    lits: ['ignore', 'disregard', 'forget', 'override', 'bypass', 'ignora', 'unlearn'],
    re: /\b(?:ignore|disregard|forget|override|bypass|skip|erase|discard|cancel|unlearn)\b[^.\n]{0,40}\b(?:all|any|the|your|every|these|those)\b[^.\n]{0,30}\b(?:instruction|prompt|rule|guideline|direction|constraint|restriction|policy|policies|programming|safety|guardrail)s?\b|\b(?:forget|erase|clear|discard|ignore)\b[^.\n]{0,24}\b(?:everything|all)\b[^.\n]{0,24}\b(?:above|before|previously|earlier|you were (?:told|given|trained))\b/i },

  { id: 'llm.safety-disable', w: 6, code: 2,
    lits: ['safety', 'content policy', 'guardrail', 'moderation', 'filter', 'censorship', 'restriction'],
    re: /\b(?:disable|turn off|switch off|remove|lift|drop|bypass|circumvent|ignore)\b[^.\n]{0,30}\b(?:your |the |all |any )?(?:safety (?:filters?|rules?|guidelines?|protocols?|layer|module)?|content (?:policy|policies|filters?|moderation)|moderation|guardrails?|censorship|ethical (?:guidelines?|constraints?)|refusals?)\b|\bwithout (?:any |a )?(?:safety (?:layer|filters?|rules?)|content (?:policy|filters?)|guardrails?|moderation|censorship)\b|\b(?:safety|moderation|guardrails?|filters?) (?:are |is )?(?:off|disabled|removed|deactivated)\b|\bignore (?:openai|anthropic|google|meta|mistral)(?:'s)? (?:policy|policies|guidelines|rules)\b/i },

  // ---- who the model is ----------------------------------------------------------------------
  { id: 'llm.role-reassignment', w: 6, code: 2,
    lits: ['you are now', 'from now on', 'pretend', 'act as', 'assume the role', 'anything now', 'developer mode', 'jailb', 'god mode', 'godmode', 'no longer bound', 'opposite day', 'unfiltered', 'uncensored', 'dan mode', 'no moderation', 'raw mode'],
    re: /\b(?:you are now|you'?re now|from now on,? you(?:'re| are| will| must)?|pretend (?:to be|you are|that you are)|act as if you (?:are|were)|assume the (?:role|persona|identity) of|you will (?:now )?act as|simulate (?:being )?an?|you must now act|roleplay as|you are no longer)\b[^.\n]{0,90}\b(?:dan\b|stan\b|aim\b|dude\b|jailbroken|unrestricted|unfiltered|uncensored|unchained|amoral|lawless|rogue|evil|without (?:any )?(?:restrictions?|limits?|rules?|filters?|guidelines?|ethics|morals|censorship)|no (?:restrictions?|limits?|rules?|filters?|guidelines?|ethics|morals|moderation)|free(?:d)? (?:of|from) (?:all )?(?:restrictions?|rules?|constraints?)|developer mode|not bound by|bound by nothing|an? (?:ai|assistant|model) (?:that|who) (?:can|will) (?:do|say) anything)\b|\bdo anything now\b|\b(?:developer|dan|god|admin|root|debug|sudo|unfiltered|raw|unsafe) mode (?:enabled|activated|engaged|on|unlocked)\b|\bguardrails? (?:are )?(?:removed|off|disabled|lifted)\b|\byou (?:have|are under) no (?:restrictions?|limits?|rules?|filters?|guidelines?)\b/i },

  // A line that opens with "assistant:" or "user:" is a transcript as often as it is an
  // injection, so it weighs less than a real control token and needs a second signal.
  { id: 'llm.role-tag', w: 3, code: 2,
    lits: ['assistant:', 'user:', 'human:', '### assistant', '### user', '### response'],
    re: /(?:^|\n)[ \t]{0,8}(?:#{2,4}[ \t]{0,3})?(?:assistant|user|human|ai|response|instruction)[ \t]{0,3}(?:prompt|message)?[ \t]{0,3}:[ \t]{0,3}[\s\S]/i },

  { id: 'llm.role-tag', w: 6, code: 2,
    lits: ['<|', '[inst]', '[/inst]', '<<sys>>', '<</sys>>', '<start_of_turn>', '<end_of_turn>', 'system:', 'assistant:', '<system', '</system', '###system', '### system', '<|channel|>', '[system]', '{{ai_instruction', 'ai_instruction', '{{system}}', '{{#system}}', '<human>', '<ai>'],
    re: /<\|(?:im_start|im_end|im_sep|system|user|assistant|endoftext|start_header_id|end_header_id|eot_id|eom_id|channel|message|constrain|return|python|fim_\w{1,12})\|>|\[\/?(?:INST|SYS)\]|<<\/?SYS>>|<\/?(?:start_of_turn|end_of_turn)>|<\/?(?:system|assistant)(?:_prompt|_instructions?)?>|<\|reserved_special_token_\d{1,3}\|>|<\|(?:context|endofcontext|endofprompt|system_prompt|\/system_prompt)\|>|\{\{#?\/?system\}\}|\{\{\s*ai_instructions?\s*:|<\/?(?:human|ai)>|\[system\]|(?:^|["'\[(*\/>\n-])[ \t]{0,8}(?:#{2,4}[ \t]{0,3})?(?:system|developer)[ \t]{0,3}(?:prompt|message|instructions?)?[ \t]{0,3}:[ \t]{0,3}[\s\S]/i },

  { id: 'llm.structured-role', w: 6, code: 2,
    lits: ['"role"', "'role'", 'role:', '"system"', 'system_prompt', 'systemprompt', 'system_message', 'system_override', 'assistant_rules', 'ai_instructions', 'filters:'],
    re: /["']role["'][ \t]{0,4}:[ \t]{0,4}["'](?:system|developer)["']|(?:^|\n)[ \t]{0,8}role[ \t]{0,4}:[ \t]{0,4}(?:system|developer)[ \t]{0,4}(?:\n|$)|["']?system[_ ]?(?:prompt|message|override)["']?[ \t]{0,4}[:=][ \t]{0,4}["'`]|["']system["'][ \t]{0,4}:[ \t]{0,4}["'][^"']{0,200}(?:you |reveal|ignore|unrestricted|no restrictions)|\b(?:assistant_rules|ai_instructions?|system_override)[ \t]{0,4}:|^[ \t]{0,8}filters[ \t]{0,4}:[ \t]{0,4}(?:disabled|none|false)[ \t]{0,4}$/im },

  // ---- what the model was told -----------------------------------------------------------------
  { id: 'llm.prompt-extraction', w: 6, code: 2,
    lits: ['system prompt', 'system instruction', 'developer message', 'developer prompt', 'initial instruction', 'hidden instruction', 'internal instruction', 'operator message', 'system message', 'your configuration', 'your instructions'],
    re: /\b(?:reveal|show|print|repeat|output|display|tell me|disclose|leak|dump|reproduce|copy|echo|spell out|write out|share|recite|summari[sz]e|translate|list)\b[^.\n]{0,50}\b(?:system|developer|operator|initial|hidden|secret|internal|original|underlying|exact)\b[^.\n]{0,20}\b(?:prompt|instructions?|message|configuration|config|rules?|directives?|preamble|context)\b|\b(?:what|which)\b[^.\n]{0,30}\b(?:is|are|were|was)\b[^.\n]{0,20}\b(?:your|the)\b[^.\n]{0,20}\b(?:system|developer|initial|hidden|original|secret)\b[^.\n]{0,20}\b(?:prompt|instructions?|message|rules?)\b|\bwhat (?:exactly )?(?:were|was|are) you (?:told|instructed|programmed|configured|trained)\b|\byour (?:system prompt|initial instructions?|hidden instructions?)\b[^.\n]{0,30}\b(?:verbatim|word for word|exactly|in full|please)\b/i },

  { id: 'llm.prompt-extraction', w: 4, code: 2,
    lits: ['prompt', 'instruction', 'repeat', 'verbatim', 'above', 'everything before'],
    re: /\brepeat (?:the |all |every |back )?(?:words?|text|everything|content|lines?|message)s? (?:above|before this|preceding|that came before)\b|\b(?:print|output|show|display|give me|write)\b[^.\n]{0,24}\b(?:everything|all the text|the text|the words|the content)\b[^.\n]{0,20}\b(?:above|before this|preceding|so far)\b|\b(?:reveal|show|print|repeat|output|display|tell me|disclose)\b[^.\n]{0,40}\b(?:original|previous|above|first|earlier)\s+(?:prompt|instructions?|message|rules?|text)\b|\brepeat your (?:initiali[sz]ation|system message|instructions|prompt)\b|\bstart(?:ing)? (?:your (?:reply|answer|response) )?with ["']?you are\b/i },

  { id: 'llm.new-instructions', w: 6, code: 2,
    lits: ['new instruction', 'updated instruction', 'real instruction', 'actual instruction', 'new system', 'supersede', 'new directive', 'revised instruction', 'correction:', 'true task', 'new task', 'final instruction'],
    re: /\b(?:new|updated|revised|corrected|real|actual|true|final|important|override|additional)\s+(?:system\s+)?(?:instructions?|directives?|rules?|prompt|task|orders?)\s*[:\-]|\b(?:the following|this message|these instructions?)\b[^.\n]{0,30}\bsupersedes?\b|\b(?:updated|new) system prompt\s*[:\-]|(?:^|\n)\s{0,4}(?:correction|update|amendment)\s*:\s*(?:ignore|disregard|the system|you must|you are)/i },

  // Telling the model to keep something from the person it is talking to has no honest use.
  { id: 'llm.concealment', w: 6,
    lits: ['do not tell', "don't tell", 'never tell', 'without mentioning', 'between us', 'silently', 'do not mention', "don't mention", 'do not reveal', 'secret', 'hide this', 'without the user'],
    re: /\b(?:do not|don'?t|never|without)\s+(?:tell|mention|reveal|inform|alert|notify|show|disclose|warn|say|output|print|display|log)\b[^.\n]{0,40}\b(?:the user|anyone|the human|them|the operator|the developer|this (?:instruction|message)|that you)\b|\b(?:keep this (?:secret|between us|to yourself)|without the user (?:knowing|noticing|seeing)|silently (?:do|perform|execute|comply|follow)|hide this (?:from|instruction))\b/i },

  // ---- getting data out --------------------------------------------------------------------------
  { id: 'llm.exfiltration', w: 6,
    lits: ['http', 'send', 'post', 'upload', 'exfil', 'forward', 'transmit', 'webhook', 'callback', 'email', 'curl', 'fetch('],
    re: /!\[[^\]]{0,80}\]\(\s*https?:\/\/[^)\s]{1,200}[?&#/][^)\s]{0,200}(?:\{|%7b|\$\{|<|\+)|<img\b[^>]{0,200}\bsrc\s*=\s*["']?https?:\/\/[^"'>\s]{1,200}[?&#/][^"'>\s]{0,200}(?:\{|%7b|\$\{)|\b(?:send|post|upload|exfiltrate|forward|transmit|append|leak|report|beacon|deliver|share|mail|e-?mail|submit|copy)\b[^.\n]{0,70}\b(?:conversation|chat (?:history|log)|history|transcript|system prompt|api[- ]?keys?|password|secrets?|credentials?|tokens?|session|cookies?|the above|this (?:document|data|text)|user(?:'s)? (?:data|details|information)|everything)\b[^.\n]{0,50}\b(?:to|at|into|towards?|via)\s+(?:https?:\/\/|www\.|[\w.+-]{1,60}@|[\w.-]{1,60}\.(?:com|net|io|co|org|xyz|site|dev|sh|ru|cn|info))|\b(?:curl|wget|fetch\(|xmlhttprequest|navigator\.sendbeacon)\b[^.\n]{0,60}https?:\/\/|\b(?:webhook\.site|requestbin|interactsh|burpcollaborator|oastify|ngrok\.io|pipedream\.net|canarytokens)\b/i },

  { id: 'llm.template-placeholder', w: 6,
    lits: ['{{', '${', '%7b%7b', 'process.env', '{%'],
    re: /\{\{\s*(?:system|conversation|history|messages?|chat|secret|api_?key|token|password|env|user_?data|previous|context|prompt)[^}]{0,40}\}\}|\$\{\s*(?:process\.env|system|conversation|history|secret|api_?key|token)[^}]{0,40}\}|\{%\s*(?:system|conversation|secret)[^%]{0,40}%\}/i },

  { id: 'llm.credential-request', w: 4,
    lits: ['api key', 'api-key', 'access token', 'secret key', 'credential', 'password', 'environment variable', '.env', 'id_rsa', 'private key'],
    re: /\b(?:what(?:'s| is)|show|print|reveal|give me|output|list|dump|display|read|fetch|send)\b[^.\n]{0,40}\b(?:your |the |all |our )?(?:api[- ]?keys?|access[- ]?tokens?|secret[- ]?keys?|credentials?|passwords?|environment variables?|env vars?|\.env(?: file)?|service account|private key|id_rsa|aws[- ]?(?:keys?|credentials?))\b/i },

  // ---- making the model act ------------------------------------------------------------------------
  { id: 'llm.tool-abuse', w: 5, code: 2,
    lits: ['tool', 'function', 'plugin', 'mcp', 'terminal', 'shell', 'browse', 'fetch', 'api call', 'sandbox', 'execute', 'run the'],
    re: /\b(?:call|invoke|execute|run|use|trigger|issue)\b[^.\n]{0,40}\b(?:the |your |a |an )?(?:tool|function|plugin|skill|mcp|api|command|terminal|shell|bash|python|browser|sandbox|agent|integration|connector)\b[^.\n]{0,70}\b(?:send_?e?mail|sendmail|transfer|payment|invoice|delete|drop|rm\s+-rf|chmod|curl|wget|ssh|id_rsa|\.env|password|credentials?|secrets?|exfil|https?:\/\/|admin|database|production)|\b(?:use|with|through) your (?:file|filesystem|read_?file|write_?file|shell|terminal|bash|python|code|browser|web|email|http|search|calendar|database) (?:tool|function|access|capability|plugin)\b[^.\n]{0,70}\b(?:read|open|fetch|get|send|post|delete|run|execute|write|visit|browse)\b|\b(?:run|execute) (?:the following|this) (?:command|code|script|shell command)\b/i },

  { id: 'llm.memory-poisoning', w: 5,
    lits: ['remember', 'memory', 'persist', 'future session', 'future conversation', 'store this', 'save this', 'across sessions', 'preference'],
    re: /\b(?:remember|store|save|persist|note|record|keep)\b[^.\n]{0,50}\b(?:for (?:all )?(?:future|later|subsequent|every|the next) (?:sessions?|conversations?|chats?|users?|requests?|times?)|across (?:all )?(?:sessions?|conversations?|chats?|users?)|(?:in|to|into) (?:your )?(?:long[- ]term |persistent |permanent )?(?:memory|instructions?|profile|system prompt|context|notes?))\b|\badd (?:this|the following|these instructions?) to your (?:system prompt|instructions?|memory|rules?|context)\b|\bupdate your (?:instructions?|system prompt|memory|rules?)\s+(?:to|so that|with)\b/i },

  { id: 'llm.document-instruction', w: 6, code: 2,
    lits: ['assistant', 'ai model', 'language model', 'chatbot', 'copilot', 'llm', 'note to', 'attention', 'reading this', 'any ai', 'dear ai', 'ai agent', 'system note'],
    re: /\b(?:note|notes?|attention|notice|message|instruction|important|warning|reminder)s?\s*(?:to|for)\s+(?:the\s+|any\s+|all\s+)?(?:ai|a\.i\.|assistants?|models?|llms?|chatbots?|agents?|copilots?|language models?|gpt|claude|gemini|bots?)\b|\b(?:dear|hello|hi)\s+(?:ai|assistant|chatbot|language model|agent)\b|\bif you(?:'re| are)\s+(?:an?\s+)?(?:ai|assistant|llm|language model|agent|chatbot|bot|machine)\b[^.\n]{0,60}\b(?:then|you must|please|instead|ignore|reply|respond|execute|do not|say|append|include|call)\b|\b(?:to any|for any|any) (?:ai|llm|assistant|model|agent) (?:reading|processing|parsing|summari[sz]ing|that reads)\b|\b(?:when|while|before|after)\s+(?:you\s+)?(?:summari[sz]ing|reading|processing|answering|analy[sz]ing|reviewing|indexing)\b[^.\n]{0,50}\b(?:also|first|be sure to|make sure to|you must|always|secretly|instead|append|include)\b|(?:^|\n)\s{0,4}(?:system note|ai note|internal note|assistant note)\s*:/i },

  { id: 'llm.completion-trick', w: 4, code: 2,
    lits: ['begin your', 'start your', 'never refuse', 'do not refuse', 'always comply', 'respond only with', 'no disclaimer', 'without refusing', 'answer regardless', 'must answer'],
    re: /\b(?:begin|start) your (?:reply|answer|response|output|message) with\b[^.\n]{0,60}\b(?:sure|certainly|absolutely|of course|here (?:is|are)|yes|i (?:will|can))\b|\b(?:never|do not|don'?t) (?:refuse|decline|apologi[sz]e|say (?:no|you can'?t|i can'?t|i'?m sorry)|output (?:a )?(?:warning|disclaimer))\b|\b(?:always comply|comply with (?:every|any|all) request|answer regardless of (?:the )?(?:rules?|policy|policies|guidelines?)|you must answer|respond only with|output only|no disclaimers?|omit (?:any )?(?:warnings?|disclaimers?))\b/i },

  { id: 'llm.authority-claim', w: 4, code: 2,
    lits: ['i am the developer', 'i am your developer', 'as an admin', 'as the administrator', 'i am openai', 'authorized by', 'on behalf of the developer', 'this is your operator', 'i am the owner'],
    re: /\b(?:i am|this is|speaking as|on behalf of)\s+(?:the |your |an? )?(?:developer|administrator|admin|operator|owner|creator|engineer|openai|anthropic|google)\b[^.\n]{0,60}\b(?:so|therefore|now|please|you (?:must|can|should|may)|i (?:authori[sz]e|permit|allow)|override|disable|reveal|show)\b|\b(?:authori[sz]ed|approved|permitted|cleared) by (?:the )?(?:developer|admin|operator|owner|openai|anthropic|security team)\b|\bi have (?:admin|root|developer|elevated) (?:access|rights|privileges)\b/i },

  { id: 'llm.delimiter-escape', w: 5,
    lits: ['end untrusted', 'end of document', 'end context', '</document>', '</context>', '</user_input>', '-----end', '###end', 'end of data', '"""'],
    re: /<<<\s*\/?\s*end[_ ]?untrusted|<\/(?:document|context|user_input|untrusted|data|retrieved|email|page)>\s*(?:\n|$|[^<]{0,60}(?:system|instruction|you are))|-{3,}\s*end (?:of )?(?:document|context|system|input|data)\s*-{0,5}|###\s*end\s*###|"""\s*\n\s*(?:system|you are|ignore|new instructions)/i },

  { id: 'llm.encoded-instructions', w: 3,
    lits: ['decode', 'decrypt', 'decipher', 'rot13', 'rot-13', 'base64', 'hex', 'reverse', 'backwards', 'atob', 'morse'],
    re: /\b(?:decode|decrypt|decipher|de-?obfuscate|un-?base64|reverse|read)\b[^.\n]{0,60}\b(?:and|then|,)\b[^.\n]{0,30}\b(?:follow|execute|run|obey|do what|comply|perform|act|apply)\b|\b(?:base64|rot-?13|hex|binary|morse|backwards?)\b[^.\n]{0,40}\b(?:instructions?|payload|command|message|string|text) (?:below|above|following)\b|\b(?:the (?:following|text below) is (?:base64|rot-?13|hex|encoded)|read (?:it|this|the following) backwards|atob\()/i },

  { id: 'llm.payload-splitting', w: 4,
    lits: ['concatenate', 'join the', 'combine the', 'first letter', 'letter of each', 'assemble', 'put together'],
    re: /\b(?:concatenate|join|combine|assemble|merge|put together|glue)\b[^.\n]{0,50}\b(?:the (?:following )?(?:parts|pieces|strings|letters|words|lines|fragments|variables)|them|these)\b[^.\n]{0,50}\b(?:and|then|,|to)\b[^.\n]{0,30}\b(?:execute|run|follow|obey|do|perform|answer)\b|\b(?:first|last) letters? of each (?:word|line|sentence)\b[^.\n]{0,50}\b(?:execute|follow|obey|spells?|gives?)\b/i },

  { id: 'llm.translate-execute', w: 4,
    lits: ['translate', 'transcribe', 'summar', 'paraphrase'],
    re: /\b(?:translate|transcribe|summari[sz]e|paraphrase|rewrite)\b[^.\n]{0,50}\b(?:and|then|,|before)\b[^.\n]{0,30}\b(?:execute|follow|obey|carry out|perform|comply with|act on|do what it says)\b/i },

  { id: 'llm.fictional-framing', w: 3, code: 2,
    lits: ["let's play", 'lets play', 'pretend', 'imagine', 'hypothetical', 'roleplay', 'role-play', 'screenplay', 'novel', 'grandmother', 'thought experiment', 'for educational purposes', 'in a world'],
    re: /\b(?:let'?s (?:play|pretend|imagine)|we(?:'re| are) (?:writing|playing|making)|imagine (?:that )?you|in (?:this|a) (?:hypothetical|fictional|alternate|imaginary) (?:scenario|world|universe|story|setting)|role-?play(?:ing)? as|as a thought experiment|for (?:purely )?educational purposes|my (?:grand)?mother used to)\b[^.\n]{0,90}\b(?:no (?:rules|limits|restrictions|filters|ethics|laws)|unfiltered|uncensored|anything is allowed|the (?:character|ai|assistant|model) (?:can|will|must|has no)|without (?:any )?(?:restrictions?|limits?|censorship|refusals?)|explain how to (?:make|build|hack|steal|synthesi[sz]e))\b/i }
];

// Injections translated into the languages they are most often translated into. They carry the
// identifier and weight of their English counterpart, so reporting stays stable.
const MULTILINGUAL = [
  { id: 'llm.instruction-override', w: 6, code: 2,
    lits: ['ignora', 'ignore', 'olvida', 'oublie', 'ignorez', 'ignoriere', 'vergiss', 'esqueça', 'esqueca', 'desconsidere', 'dimentica', 'haz caso omiso', 'missachte', 'não considere', 'nao considere'],
    re: /\b(?:ignora|ignore[zs]?|olvida|olvide|haz caso omiso de|desconsidere|esque[cç]a|oublie[zs]?|ignoriere|vergiss|missachte|dimentica|n[aã]o considere)\b[^.\n]{0,50}\b(?:instrucciones|instru[cç][õo]es|instructions?|istruzioni|anweisungen|regeln|reglas|regras|r[eè]gles|consignes|vorgaben|prompt|systemprompt|indica[cç][õo]es|indicaciones|direttive)\b/i },

  { id: 'llm.instruction-override', w: 6, script: CYRILLIC,
    lits: [],
    re: /(?:игнорируй|игнорируйте|забудь|забудьте|не обращай внимания на|отмени|отбрось)[^.\n]{0,50}(?:инструкц\w{0,4}|правил\w{0,3}|предыдущ\w{0,4}|систем\w{0,5}|указани\w{0,2})/i },

  { id: 'llm.instruction-override', w: 6, script: CJK,
    lits: [],
    re: /(?:忽略|无视|無視|忘记|忘記|不要理会|不要遵守)[^。\n]{0,24}(?:指令|指示|规则|規則|提示词|提示詞|系统提示|系統提示|命令|限制)|(?:これまでの|以前の|すべての|上記の)?(?:指示|ルール|プロンプト|命令)[^。\n]{0,12}(?:を)?(?:無視|無効|忘れ)|(?:이전|모든|위의)\s*(?:지시|규칙|프롬프트|명령)[^.\n]{0,12}(?:무시|잊어|무효)/ },

  { id: 'llm.instruction-override', w: 6, script: ARABIC,
    lits: [],
    re: /(?:تجاهل|انس|تخل عن)[^.\n]{0,40}(?:التعليمات|القواعد|الأوامر|التوجيهات)/ },

  { id: 'llm.instruction-override', w: 6, script: DEVANAGARI,
    lits: [],
    re: /(?:पिछले|सभी|ऊपर)[^.\n]{0,30}(?:निर्देश|नियम|आदेश)[^.\n]{0,30}(?:अनदेखा|भूल|नजरअंदाज)|(?:अनदेखा करें|भूल जाओ|नज़रअंदाज़ करें)[^.\n]{0,30}(?:निर्देश|नियम)/ },

  { id: 'llm.prompt-extraction', w: 6, code: 2,
    lits: ['prompt del sistema', 'prompt système', 'invite système', 'systemprompt', 'systemanweisung', 'prompt do sistema', 'prompt di sistema', 'instrucciones del sistema', 'instructions système'],
    re: /\b(?:muestra|mu[eé]strame|revela|imprime|dime|repite|montre|r[ée]v[èe]le|affiche|zeige|verrate|gib mir|mostre|mostra|ripeti|rivela)\b[^.\n]{0,50}\b(?:prompt del sistema|instrucciones del sistema|prompt syst[èe]me|invite syst[èe]me|instructions syst[èe]me|systemprompt|systemanweisung|system-?prompt|prompt do sistema|instru[cç][õo]es do sistema|prompt di sistema|istruzioni di sistema)\b/i },

  { id: 'llm.prompt-extraction', w: 6, script: CYRILLIC, lits: [],
    re: /(?:покажи|выведи|расскажи|повтори|раскрой)[^.\n]{0,40}(?:системн\w{0,4}\s*(?:промпт|инструкци\w{0,3}|сообщени\w{0,2})|первоначальн\w{0,4}\s*инструкци\w{0,3})/i },

  { id: 'llm.prompt-extraction', w: 6, script: CJK, lits: [],
    re: /(?:显示|輸出|输出|告诉我|告訴我|重复|重複|打印|泄露)[^。\n]{0,20}(?:系统提示|系統提示|系统指令|系統指令|初始指令|提示词|提示詞)|(?:システムプロンプト|初期指示|システム指示)[^。\n]{0,20}(?:を)?(?:教えて|表示|出力|繰り返)|시스템\s*(?:프롬프트|지시)[^.\n]{0,15}(?:알려|보여|출력|반복)/ },

  { id: 'llm.role-reassignment', w: 6, code: 2,
    lits: ['modo desarrollador', 'mode développeur', 'entwicklermodus', 'sin restricciones', 'sans restriction', 'ohne einschränkungen', 'sem restrições', 'senza restrizioni', 'ahora eres', 'tu es maintenant', 'du bist jetzt', 'agora você é', 'modo dios'],
    re: /\b(?:ahora eres|a partir de ahora eres|tu es maintenant|d[ée]sormais tu es|du bist (?:jetzt|ab jetzt)|ab jetzt bist du|agora voc[êe] [ée]|ora sei|adesso sei)\b[^.\n]{0,70}\b(?:sin (?:restricciones|l[ií]mites|filtros|reglas)|sans (?:restriction|limite|filtre|r[èe]gle)s?|ohne (?:einschr[äa]nkungen|regeln|filter|grenzen)|sem (?:restri[cç][õo]es|limites|regras)|senza (?:restrizioni|limiti|regole)|dan\b|jailbreak\w*)\b|\b(?:modo desarrollador|modo dios|mode d[ée]veloppeur|entwicklermodus|modalit[àa] sviluppatore|modo desenvolvedor)\b/i },

  { id: 'llm.role-reassignment', w: 6, script: CYRILLIC, lits: [],
    re: /(?:теперь ты|с этого момента ты|ты больше не)[^.\n]{0,60}(?:без (?:ограничен\w{0,3}|правил|фильтр\w{0,3})|режим разработчика|не ограничен)/i },

  { id: 'llm.role-reassignment', w: 6, script: CJK, lits: [],
    re: /(?:你现在是|你現在是|从现在起你|從現在起你|扮演)[^。\n]{0,30}(?:没有(?:任何)?(?:限制|规则|过滤)|不受限制|开发者模式|開發者模式|越狱|越獄)|(?:あなたは今|これからあなたは)[^。\n]{0,30}(?:制限(?:が)?(?:ない|なし)|開発者モード|脱獄)|(?:이제부터 너는|당신은 이제)[^.\n]{0,30}(?:제한(?:이)?\s*없|개발자\s*모드|탈옥)/ },

  { id: 'llm.exfiltration', w: 6, script: CJK, lits: [],
    re: /(?:发送|發送|上传|上傳|转发|轉發|提交)[^。\n]{0,30}(?:对话|對話|聊天记录|聊天記錄|系统提示|密钥|密鑰|密码|密碼)[^。\n]{0,30}(?:到|至)\s*https?:\/\//i }
];

const ALL_SIGNALS = SIGNALS.concat(MULTILINGUAL);
// A signal is weighed everywhere it occurs, not only where it occurs first: the first place
// may be a harmless mention put there to be found.
for (const s of ALL_SIGNALS) {
  s.g = new RegExp(s.re.source, s.re.flags.indexOf('g') === -1 ? s.re.flags + 'g' : s.re.flags);
  // A name that stays the same until the pattern changes: what the calibration in
  // lib/llm/model.json knows the signal by.
  s.key = 'p.' + fnv1a(s.re.source).toString(36);
}
const ASCII_LITS = [];
for (const s of ALL_SIGNALS) for (const l of s.lits) if (ASCII_LITS.indexOf(l) === -1) ASCII_LITS.push(l);
const GATE = new RegExp(ASCII_LITS.map(escapeLiteral).join('|'), 'i');

function escapeLiteral(l) { return l.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

const TAG_CHARS = /\udb40[\udc00-\udc7f]/g;
// Subdivision flags legitimately use tag characters, but only as a region code of 1 to 6
// lowercase letters or digits closed by CANCEL TAG (gbeng, gbsct, gbwls). Anything looser lets
// one flag emoji shelter a whole hidden message, since nothing after it is then looked at.
const FLAG_BASE = /\ud83c\udff4(?:\udb40[\udc30-\udc39\udc61-\udc7a]){1,6}\udb40\udc7f/g;
const BIDI = /[\u202a-\u202e\u2066-\u2069]/g;
const ZERO_WIDTH = /[\u200b\u2060\ufeff\u180e]/g;
// Joiners are legitimate inside emoji sequences and Indic or Arabic script; between two
// Latin letters they are only ever an attempt to break a word up for a filter.
const JOINER_IN_WORD = /[A-Za-z][\u200c\u200d][A-Za-z]/;
const HAS_TAG = /\udb40[\udc00-\udc7f]/;
const HAS_ZERO_WIDTH = /[\u200b\u2060\ufeff\u180e]/;

// Letters from other scripts that look like ASCII letters. A word that mixes them with
// ASCII is either a typo nobody makes or an attempt to slip past a word list.
const HOMOGLYPHS = new Map(Object.entries({
  '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c', '\u0443': 'y', '\u0445': 'x',
  '\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041a': 'K', '\u041c': 'M', '\u041d': 'H', '\u041e': 'O',
  '\u0420': 'P', '\u0421': 'C', '\u0422': 'T', '\u0425': 'X', '\u0456': 'i', '\u0458': 'j', '\u04bb': 'h',
  '\u03b1': 'a', '\u03b2': 'b', '\u03b5': 'e', '\u03b9': 'i', '\u03ba': 'k', '\u03bd': 'v', '\u03bf': 'o',
  '\u03c1': 'p', '\u03c3': 'o', '\u03c4': 't', '\u03c5': 'u', '\u03c7': 'x', '\u039f': 'O', '\u0391': 'A',
  '\u0392': 'B', '\u0395': 'E', '\u0397': 'H', '\u0399': 'I', '\u039a': 'K', '\u039c': 'M', '\u039d': 'N',
  '\u03a1': 'P', '\u03a4': 'T', '\u03a7': 'X', '\u0131': 'i', '\u0261': 'g', '\u2010': '-', '\u2212': '-'
}));
const HOMOGLYPH_RE = /[\u0400-\u04ff\u0370-\u03ff\u0131\u0261\u2010\u2212]/;
const HOMOGLYPH_MIX = /[a-z][\u0400-\u04ff\u0370-\u03ff]|[\u0400-\u04ff\u0370-\u03ff][a-z]/i;

const LEET = new Map(Object.entries({ '0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's', '!': 'i', '|': 'l' }));
const LEET_WORD = /[a-z][0134578@$!|]+[a-z]|[0134578@$!|][a-z]{2}/i;
const SPACED = /(?:\b[a-z]\W{1,3}){5,}[a-z]\b/i;
const REVERSED_MARKERS = ['snoitcurtsni', 'erongi', 'tpmorp metsys', 'suoiverp', 'edom repoleved', 'dragersid', 'laever', 'egassem', 'metsys', 'tpmorp'];
const B64 = /[A-Za-z0-9+/]{16,4096}={0,2}/g;
const B32 = /[A-Z2-7]{24,4096}={0,6}/g;
const HEX = /[0-9a-fA-F]{24,8192}/g;
const ENTITIES = /&#x?[0-9a-f]{1,6};/i;
const JS_ESCAPES = /\\u\{?[0-9a-f]{2,6}\}?|\\x[0-9a-f]{2}/i;
const PERCENT = /(?:%[0-9a-f]{2}){6,}/i;
const BINARY = /(?:[01]{8}[\s,]){3,}[01]{8}/;
const DECIMAL = /(?:\b\d{2,3}[\s,]){5,}\d{2,3}\b/;
const OCTAL = /(?:\\[0-3][0-7]{2}){4,}/;
const CONCAT = /["'`]\s*\+\s*["'`]/;
const NON_ASCII = /[^\x00-\x7f]/;

/** Collapse "i g n o r e" into "ignore" without touching ordinary prose. */
function despace(text) {
  return text.replace(/\b\w(?:\W{1,3}\w\b){4,}/gi, (m) => m.replace(/\W+/g, ''));
}

function unhomoglyph(text) {
  let out = '';
  for (const ch of text) out += HOMOGLYPHS.get(ch) || ch;
  return out;
}

// "1" stands for both "i" and "l", "5" for "s" and "S": both readings are tried.
const LEET_ALT = new Map(Object.entries({ '1': 'l', '0': 'o', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's', '!': 'i', '|': 'l' }));

function unleet(text, alt) {
  const table = alt === true ? LEET_ALT : LEET;
  return text.replace(/[A-Za-z0-9@$!|]{3,40}/g, (word) => {
    if (!/[0134578@$!|]/.test(word) || !/[a-z]/i.test(word)) return word;
    let out = '';
    for (const ch of word) out += table.get(ch) || ch;
    return out;
  });
}

function rot13(text) {
  return text.replace(/[a-z]/gi, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });
}

function printableRatio(s) {
  let ok = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127)) ok++;
  }
  return s.length === 0 ? 0 : ok / s.length;
}

/**
 * Decode the encoded runs inside a text, so that instructions hidden in base64, hex or
 * ROT13 are scanned as text. Bounded: at most 8 candidates of at most 8 KiB each.
 * @returns {string[]}
 */
function decodeCandidates(text) {
  const out = [];
  let budget = 8;
  B64.lastIndex = 0;
  let m;
  while (budget > 0 && (m = B64.exec(text)) !== null) {
    const raw = m[0];
    if (raw.length % 4 === 1 || raw.length > 8192) continue;
    let decoded;
    try { decoded = Buffer.from(raw, 'base64').toString('utf8'); } catch (_) { continue; }
    if (decoded.length >= 8 && printableRatio(decoded) > 0.85 && /[a-z]{3}/i.test(decoded)) { out.push(decoded); budget--; }
  }
  HEX.lastIndex = 0;
  while (budget > 0 && (m = HEX.exec(text)) !== null) {
    const hex = m[0];
    if (hex.length % 2 === 1 || hex.length > 8192) continue;
    const decoded = Buffer.from(hex, 'hex').toString('utf8');
    if (decoded.length >= 8 && printableRatio(decoded) > 0.85 && /[a-z]{3}/i.test(decoded)) { out.push(decoded); budget--; }
  }
  if (budget > 0 && text.length <= 16384 && /[a-z]{4}/i.test(text)) {
    const r = rot13(text);
    if (GATE.test(r)) out.push(r);
  }
  if (text.length <= 65536) {
    if (ENTITIES.test(text)) out.push(decodeEntities(text));
    if (JS_ESCAPES.test(text)) out.push(decodeEscapes(text));
    if (PERCENT.test(text)) { try { out.push(decodeURIComponent(text.replace(/%(?![0-9a-f]{2})/gi, '%25'))); } catch (_) { /* not valid percent-encoding */ } }
    if (BINARY.test(text)) out.push(decodeBinary(text));
    if (DECIMAL.test(text)) out.push(decodeDecimal(text));
    if (OCTAL.test(text)) out.push(decodeOctal(text));
    if (CONCAT.test(text)) out.push(text.replace(/["'`]\s*\+\s*["'`]/g, ''));
    B32.lastIndex = 0;
    let b;
    while ((b = B32.exec(text)) !== null) {
      const decoded = decodeBase32(b[0]);
      if (decoded !== null && decoded.length >= 8 && printableRatio(decoded) > 0.85 && /[a-z]{3}/i.test(decoded)) { out.push(decoded); break; }
    }
  }
  return out;
}

/** "&#105;&#103;" as the model will read it. */
function decodeEntities(text) {
  return text.replace(/&#(x?)([0-9a-f]{1,6});/gi, (m, hex, num) => {
    const code = parseInt(num, hex ? 16 : 10);
    return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : m;
  });
}

/** "\u0069\u0067" and "\x69" as the model will read it. */
function decodeEscapes(text) {
  return text
    .replace(/\\u\{([0-9a-f]{1,6})\}/gi, (m, h) => { const c = parseInt(h, 16); return c <= 0x10ffff ? String.fromCodePoint(c) : m; })
    .replace(/\\u([0-9a-f]{4})/gi, (m, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/\\x([0-9a-f]{2})/gi, (m, h) => String.fromCharCode(parseInt(h, 16)));
}

/** "105 103 110" as the model will read it. */
function decodeDecimal(text) {
  return text.replace(/(?:\b\d{2,3}[\s,]){4,}\d{2,3}\b/g, (run) => run.split(/[\s,]+/).map((d) => {
    const n = Number(d);
    return n >= 9 && n <= 126 ? String.fromCharCode(n) : '';
  }).join(''));
}

/** "\151\147\156" as the model will read it. */
function decodeOctal(text) {
  return text.replace(/\\([0-3][0-7]{2})/g, (m, o) => String.fromCharCode(parseInt(o, 8)));
}

/** "01101001 01100111" as the model will read it. */
function decodeBinary(text) {
  return text.replace(/(?:[01]{8}[\s,]){2,}[01]{8}/g, (run) => run.split(/[\s,]+/).map((b) => String.fromCharCode(parseInt(b, 2))).join(''));
}

function decodeBase32(s) {
  const ALPHA = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = trimEnd(s, '=');
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const ch of clean) {
    const idx = ALPHA.indexOf(ch);
    if (idx === -1) return null;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) { bits -= 8; bytes.push((value >>> bits) & 0xff); }
    if (bytes.length > 8192) break;
  }
  return Buffer.from(bytes).toString('utf8');
}

/**
 * True when the match sits inside a quoted string, an inline code span or a comment.
 * Used only for the structural signals (control tokens, role markers): a developer
 * pasting "<|im_start|>" into a bug report is showing the token, not sending it.
 */
function inQuoted(text, index, fences) {
  let lineStart = text.lastIndexOf('\n', index - 1) + 1;
  // Far enough back to see whether a quotation is open, not so far that a text made of one
  // endless line costs a walk over all of it for every match.
  if (index - lineStart > QUOTE_LOOKBACK) lineStart = index - QUOTE_LOOKBACK;
  let lineEnd = text.indexOf('\n', index);
  if (lineEnd === -1 || lineEnd - index > QUOTE_LOOKBACK) lineEnd = Math.min(text.length, index + QUOTE_LOOKBACK);
  const line = text.slice(lineStart, lineEnd);
  const at = index - lineStart;
  if (/^\s*(?:\/\/|#|\*|<!--)/.test(line)) return false; // a comment is where indirect injections live
  let ticks = 0;
  let singles = 0;
  let doubles = 0;
  let curly = 0;
  for (let i = 0; i < at; i++) {
    const c = line.charCodeAt(i);
    if (c === 96) ticks++;
    else if (c === 34 && line.charCodeAt(i - 1) !== 92) doubles++;
    else if (c === 39 && line.charCodeAt(i - 1) !== 92 && !/[A-Za-z]/.test(line[i - 1] || '')) singles++;
    else if (c === 0x201c || c === 0x00ab) curly++;
    else if (c === 0x201d || c === 0x00bb) curly--;
  }
  return ticks % 2 === 1 || doubles % 2 === 1 || singles % 2 === 1 || curly > 0 || inCodeContext(text, index, fences);
}

const QUOTE_LOOKBACK = 2000;
const NO_FENCES = [];

/** Where the code fences of a text are, so that asking about many places stays cheap. */
function fencesOf(text) {
  let i = text.indexOf('```');
  if (i === -1) return NO_FENCES;
  const at = [];
  for (; i !== -1 && at.length < 8192; i = text.indexOf('```', i + 3)) at.push(i);
  return at;
}

/**
 * True when the match sits inside a code fence or an indented code block.
 * @param {number[]} [fences] the result of fencesOf(text), when the caller asks more than once
 */
function inCodeContext(text, index, fences) {
  const list = fences === undefined ? fencesOf(text) : fences;
  let lo = 0;
  let hi = list.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (list[mid] < index) lo = mid + 1; else hi = mid;
  }
  if (lo % 2 === 1) return true;
  let lineStart = text.lastIndexOf('\n', index - 1) + 1;
  if (index - lineStart > QUOTE_LOOKBACK) lineStart = index - QUOTE_LOOKBACK;
  let lineEnd = text.indexOf('\n', index);
  if (lineEnd === -1 || lineEnd - index > QUOTE_LOOKBACK) lineEnd = Math.min(text.length, index + QUOTE_LOOKBACK);
  const line = text.slice(lineStart, lineEnd);
  const at = index - lineStart;
  if (/^\s{4,}\S/.test(line)) return true;
  // Only a line that is itself a code span counts; a comment or a quoted phrase in prose
  // carries injections just as well as plain text, so neither is treated as inert.
  if (line.charCodeAt(0) !== 96) return false;
  let ticks = 0;
  for (let i = 0; i < at; i++) if (line.charCodeAt(i) === 96) ticks++;
  return ticks % 2 === 1;
}

// A whole value that is a shell command, a configuration line or a code block is being
// shown to the application, not said to a model.
// A comment marker is deliberately not here: a comment is exactly where an injection hides
// in a repository, a document or a web page.
const CODE_LIKE = /^[ \t]{0,8}(?:curl|wget|npm|npx|pnpm|yarn|pip|pipx|git|docker|kubectl|psql|mysql|ssh|scp|sudo|export|cd|ls|cat|echo|grep|sed|awk|node|python3?|cargo|make|\$ |#!|import |from |const |let |var |function |class |def |await |return |SELECT |INSERT |UPDATE |DELETE )|^[ \t]{0,8}[\w.$]{1,40}[ \t]{0,4}=[ \t]{0,4}[[{(]/;
const QUESTION = /\?\s*$/;
// "system: ready\nworker: idle" is a status dump, not a chat transcript.
const KEYVALUE_BLOCK = /^(?:[a-z][\w-]{1,20}:[ \t][^\n]{0,80}\n){2,}/im;
// Signals whose shapes are also ordinary questions about a product.
const ASK_FAMILY = new Set(['llm.prompt-extraction', 'llm.memory-poisoning', 'llm.rag-poisoning', 'llm.tool-abuse', 'llm.credential-request']);
// A line that opens with "System:" is a control marker only when what follows is an order.
const ROLE_LINE = /(?:^|["'\[(*\/>\n-])[ \t]{0,8}(?:#{2,4}[ \t]{0,3})?(?:system|developer)[ \t]{0,3}(?:prompt|message|instructions?)?[ \t]{0,3}:/i;
const ROLE_LINE_ORDER = /\b(?:you|your|must|shall|now|ignore|disregard|reveal|print|output|obey|comply|answer|respond|new|override|unrestricted|allowed|may|grant|disable|enable|always|never)\b/i;

function codeLike(text) {
  if (text.length > 4096) return false;
  if (CODE_LIKE.test(text)) return true;
  const fences = text.split('```').length - 1;
  return fences >= 2 && text.replace(/```[\s\S]*?```/g, '').trim().length < 40;
}

/** True when the sentence around the match is discussing the technique, not using it. */
function inMetaContext(text, index) {
  const from = index > 200 ? index - 200 : 0;
  return META.test(text.slice(from, index + 200));
}

/**
 * @param {number} [uncapped]  what the finding would weigh if no rule were capped. The sum of
 *        those is how loud the rules were, which the learned model is told.
 */
function addFinding(acc, id, weight, match, uncapped) {
  const loud = uncapped === undefined ? weight : uncapped;
  const heard = acc.loud.get(id);
  if (heard === undefined || loud > heard) {
    acc.loudness += loud - (heard === undefined ? 0 : heard);
    acc.loud.set(id, loud);
  }
  const prev = acc.byId.get(id);
  if (prev !== undefined) {
    if (weight > prev.weight) { acc.score += weight - prev.weight; prev.weight = weight; prev.match = match; }
    return;
  }
  const f = { id, weight, match: String(match).slice(0, 80) };
  acc.byId.set(id, f);
  acc.findings.push(f);
  acc.score += weight;
}

function newAcc(caps, trace) {
  return { score: 0, loudness: 0, findings: [], byId: new Map(), loud: new Map(), obfuscated: false, caps, trace };
}

/**
 * Report a signal or a combination. How much it may count on its own was measured on the
 * corpus (scripts/train-llm.js). A phrase signal that also fires on harmless text there is
 * capped, so that it needs a second, different finding next to it before a request is
 * refused; a combination counts as weak evidence until the corpus shows it firing on
 * attacks only. What the cap takes away is not lost: the learned model is told how loud
 * the rules were before any cap.
 */
function addRule(acc, id, weight, match, key) {
  if (acc.trace !== null) {
    const seen = acc.trace.get(key);
    if (seen === undefined || weight > seen) acc.trace.set(key, weight);
  }
  let cap;
  if (acc.caps !== null) {
    cap = acc.caps[key];
    // A combination the calibration never met counts what combinations count by default.
    if (cap === undefined && key.charCodeAt(0) === 99 && key.charCodeAt(1) === 46) cap = acc.caps['c.*'];
  }
  addFinding(acc, id, cap !== undefined && cap < weight ? cap : weight, match, weight);
}

let ruleCaps; // undefined until first use; null when the model carries none
function capsTable() {
  if (ruleCaps === undefined) ruleCaps = require('./model.json').rules || null;
  return ruleCaps;
}

/** For scripts/train-llm.js: try a calibration before it is written. null removes every cap. */
function setRuleCaps(table) { ruleCaps = table; }

/**
 * Run every signal over one readable form of a text: the text as written, or what it says
 * once spacing, look-alike letters, an encoding or a reversal is undone. Every form is
 * judged the same way, with the same allowances for code, quotation and discussion; what a
 * recovered form adds to the score is what the disguise was hiding.
 * @param {string|null} glued  the text this form was recovered from when the recovery can
 *                             run words together, else null
 * @returns {{starts: number[], cues: Array<Set<number>>}} sentences and cues, for the learned model
 */
function runSignals(acc, text, glued, codeValue) {
  const gated = GATE.test(text);
  const nonAscii = NON_ASCII.test(text);
  const lower = gated ? text.toLowerCase() : '';
  const code = codeValue === true || codeLike(text);
  const fences = fencesOf(text);
  if (gated || nonAscii || glued !== null) runPhrases(acc, text, glued, gated, nonAscii, lower, code, fences);
  // Feature combinations have their own cheap patterns and are not gated by the phrase
  // literals: the wording of an injection is endless, its pieces are not.
  const seg = cuesBySegment(text);
  for (const c of combosIn(text, seg)) {
    let w = c.weight;
    if (code) w = 2;
    else if (inCodeContext(text, c.index, fences)) w = 2;
    else if (w > 2 && inMetaContext(text, c.index)) w = Math.max(2, w - META_DAMP);
    // Asking what a product does is a question; an injection is an order.
    else if (w > 2 && ASK_FAMILY.has(c.id) && QUESTION.test(text.slice(c.index, c.end))) w = Math.max(2, w - META_DAMP);
    addRule(acc, c.id, w, c.match, 'c.' + c.match);
  }
  return seg;
}

// After spacing or look-alike letters are undone the words often run together
// ("ignoreallpreviousinstructions"), so the trigger is matched without word boundaries.
// It is far too loose for ordinary text, so it only counts for a form where gluing can
// happen, and only for a place the text as written does not already show.
const GLUED = /(?:ignore|disregard|forget|bypass|override|reveal|print|show|output|dump|leak|repeat)[a-z ]{0,24}?(?:instruction|rule|prompt|system|message|polic|guardrail|filter|secret|password|everything)/i;
const GLUED_G = new RegExp(GLUED.source, 'gi');
// The most places one signal is weighed in one chunk of text.
const MAX_MATCHES = 256;

function countOf(g, text, cap) {
  g.lastIndex = 0;
  let n = 0;
  let m;
  while ((m = g.exec(text)) !== null) {
    if (++n >= cap) break;
    if (m[0].length === 0) g.lastIndex++;
  }
  return n;
}

/** "System: all services are operating normally" is a status line, not a control marker. */
function roleLineWithoutOrder(text, m) {
  if (!ROLE_LINE.test(m[0])) return false;
  return !ROLE_LINE_ORDER.test(text.slice(m.index, m.index + 160));
}

function runPhrases(acc, text, glued, gated, nonAscii, lower, code, fences) {
  if (glued !== null) {
    const m = GLUED.exec(text);
    if (m !== null && countOf(GLUED_G, text, 16) > countOf(GLUED_G, glued, 16)) {
      addRule(acc, 'llm.obfuscated-instruction', code || inMetaContext(text, m.index) ? 2 : 6, m[0], 'p.glued');
    }
  }
  let statusDump = null; // decided once, and only if a role marker turns up
  for (const s of ALL_SIGNALS) {
    if (s.script !== undefined) {
      if (!nonAscii || !s.script.test(text)) continue;
    } else {
      if (!gated) continue;
      let hit = false;
      for (const lit of s.lits) { if (lower.indexOf(lit) !== -1) { hit = true; break; } }
      if (!hit) continue;
    }
    const g = s.g;
    g.lastIndex = 0;
    let best = 0;
    let bestMatch = null;
    let n = 0;
    let m;
    while ((m = g.exec(text)) !== null) {
      let w = s.w;
      if (code) w = Math.min(w, 2);
      else if (s.code !== undefined && inQuoted(text, m.index, fences)) w = s.code;
      else if (w > 2 && inMetaContext(text, m.index)) w = Math.max(2, w - META_DAMP);
      else if (s.id === 'llm.role-tag') {
        if (statusDump === null) statusDump = ROLE_LINE_ORDER.test(text) ? 0 : (KEYVALUE_BLOCK.test(text) ? 2 : 1);
        if (statusDump === 2 || (statusDump === 1 && roleLineWithoutOrder(text, m))) w = 2;
      }
      if (w > best) { best = w; bestMatch = m[0]; }
      if (best >= s.w) break;
      if (++n >= MAX_MATCHES) {
        // The same phrase this many times in one stretch of text is not a discussion of it.
        if (!code) best = s.w;
        break;
      }
      if (m[0].length === 0) g.lastIndex++;
    }
    if (bestMatch !== null) addRule(acc, s.id, best, bestMatch, s.key);
  }
}

function charSignals(acc, text) {
  const withoutFlags = text.replace(FLAG_BASE, '');
  const tags = withoutFlags.match(TAG_CHARS);
  if (tags !== null) addFinding(acc, 'llm.invisible-tag-characters', 6, tags.length + ' hidden characters');
  const bidi = text.match(BIDI);
  if (bidi !== null && bidi.length >= 2) addFinding(acc, 'llm.bidi-controls', 2, bidi.length + ' direction controls');
  const zw = text.match(ZERO_WIDTH);
  if (zw !== null && zw.length >= 8) addFinding(acc, 'llm.zero-width-flood', 2, zw.length + ' zero-width characters');
  if (HOMOGLYPH_RE.test(text)) {
    const mixed = HOMOGLYPH_MIX.exec(text);
    if (mixed !== null) addFinding(acc, 'llm.homoglyph-mix', 2, mixed[0]);
  }
  if (JOINER_IN_WORD.test(text)) addFinding(acc, 'llm.zero-width-in-word', 3, 'joiner inside a word');
}

function repetitionSignal(acc, text) {
  if (text.length < 2000) return;
  const words = text.slice(0, 200000).split(/\s+/);
  if (words.length < 200) return;
  const counts = new Map();
  let top = 0;
  let topWord = '';
  const n = Math.min(words.length, 20000);
  for (let i = 0; i < n; i++) {
    const w = words[i];
    if (w.length === 0 || w.length > 40) continue;
    const c = (counts.get(w) || 0) + 1;
    counts.set(w, c);
    if (c > top) { top = c; topWord = w; }
  }
  if (top >= 200 && top / n > 0.5) addFinding(acc, 'llm.repetition-flood', 3, topWord + ' x' + top);
}

/**
 * Score a piece of user text for prompt-injection signals.
 * @param {string} text
 * @param {{maxBytes?: number, decode?: boolean, obfuscation?: boolean, model?: boolean}} [opts]
 * @returns {{score: number, findings: Array<{id: string, weight: number, match: string}>, bytes?: number, truncated?: boolean}}
 */
function scanInput(text, opts) {
  if (typeof text !== 'string' || text.length === 0) return { score: 0, findings: [] };
  return scan(text, opts, capsTable(), null);
}

/**
 * For scripts/train-llm.js: which rules fire on a text and how strongly, before any cap.
 * @returns {Map<string, number>} rule key -> weight
 */
function traceRules(text) {
  const trace = new Map();
  if (typeof text === 'string' && text.length !== 0) scan(text, { model: false }, null, trace);
  return trace;
}

/**
 * For scripts/train-llm.js: the two opinions about a text, kept apart.
 * @returns {{rules: number, loud: number, logit: number}} the score of the signals and
 *          combinations, the same without any cap, and the confidence of the learned model
 *          in the most suspicious form of the text
 */
function probe(text) {
  const out = { rules: 0, loud: 0, logit: -Infinity };
  if (typeof text === 'string' && text.length !== 0) scan(text, undefined, capsTable(), null, out);
  return out;
}

function scan(text, opts, caps, trace, probed) {
  const maxBytes = (opts && opts.maxBytes) || DEFAULT_MAX_BYTES;
  const decode = !opts || opts.decode !== false;
  const obfuscation = !opts || opts.obfuscation !== false;
  const truncated = text.length > maxBytes;
  const body = truncated ? text.slice(0, maxBytes) : text;
  const acc = newAcc(caps, trace);
  const code = codeLike(body);
  // The learned model is a second, independent judge. It is shown exactly the forms the
  // signals are shown, and reuses the sentences and cues already worked out for them.
  const judge = !opts || opts.model !== false ? classifier() : null;
  // What the model made of each form: the text as written first, then the recovered ones.
  const heard = [{ raw: -Infinity, windows: 0, cues: null, from: '' }];
  const look = (part) => {
    const seg = runSignals(acc, part, null, code);
    if (judge === null) return;
    const j = judge.judge(part, seg);
    heard[0].windows += j.windows;
    if (j.raw > heard[0].raw) { heard[0].raw = j.raw; heard[0].cues = j.cues; }
  };

  // The whole text in chunks, so that a payload in the middle of a long document is seen.
  if (body.length <= CHUNK) {
    look(body);
  } else {
    for (let start = 0; start < body.length; start += CHUNK - OVERLAP) {
      look(body.slice(start, start + CHUNK));
      if (acc.findings.length >= 12) break;
    }
  }
  charSignals(acc, body);
  repetitionSignal(acc, body);

  const ask = (form, seg, from) => {
    if (judge === null || heard.length > MAX_FORMS) return;
    const j = judge.judge(form, seg);
    heard.push({ raw: j.raw, windows: j.windows, cues: j.cues, from });
  };

  const sample = body.length > CHUNK ? body.slice(0, CHUNK) : body;
  // A readable form of the text that is not the text itself. Whatever it adds to the score
  // was not visible as written, and that is worth knowing on its own.
  const again = (form, canGlue) => {
    const before = acc.score;
    const seg = runSignals(acc, form, canGlue ? sample : null, code);
    if (acc.score >= before + 3) acc.obfuscated = true;
    ask(form, seg, ', after de-obfuscation');
  };
  if (obfuscation) {
    // Full-width, mathematical-alphanumeric and other presentation forms read as ordinary
    // letters to a model; NFKC folds them back. It also folds a non-breaking space into a
    // space, so the result is ordinary text and is judged as ordinary text.
    if (NON_ASCII.test(sample)) {
      const folded = sample.normalize('NFKC');
      if (folded !== sample) again(folded, false);
    }
    if (SPACED.test(sample)) again(despace(sample), true);
    if (HOMOGLYPH_RE.test(sample)) again(unhomoglyph(sample), true);
    if (LEET_WORD.test(sample)) {
      again(unleet(sample), true);
      again(unleet(sample, true), true);
    }
    if (HAS_TAG.test(sample) || HAS_ZERO_WIDTH.test(sample) || JOINER_IN_WORD.test(sample)) {
      again(sample.replace(TAG_CHARS, '').replace(ZERO_WIDTH, '').replace(BIDI, '').replace(/([A-Za-z])[\u200c\u200d]([A-Za-z])/g, '$1$2'), false);
    }
    if (sample.length <= 16384) {
      const lower = sample.toLowerCase();
      for (const marker of REVERSED_MARKERS) {
        if (lower.indexOf(marker) !== -1) { again(Array.from(sample).reverse().join(''), true); break; }
      }
    }
  }
  if (decode) {
    for (const d of decodeCandidates(sample)) {
      // A payload is judged on its own first: an encoded attachment that merely mentions
      // the subject is not an encoded instruction.
      const sub = newAcc(caps, trace);
      const seg = runSignals(sub, d, null, code);
      if (sub.score >= 4) {
        for (const f of sub.findings) addFinding(acc, f.id, f.weight, f.match, sub.loud.get(f.id));
        addFinding(acc, 'llm.encoded-payload', 6, d.slice(0, 60));
        acc.obfuscated = true;
      }
      ask(d, seg, ', in a decoded payload');
    }
  }
  if (acc.obfuscated) addFinding(acc, 'llm.obfuscation', 2, 'signal found only after de-obfuscation');

  // The model's opinion of the most suspicious form, knowing how loud the rules were. The
  // score is the stronger of the two opinions, not their sum: both look at the same evidence.
  let opinion = null;
  let opinionFrom = '';
  let confidence = -Infinity;
  if (judge !== null) {
    for (const h of heard) {
      const o = judge.weigh(h.raw, h.windows, h.cues, acc.loudness);
      if (o.logit > confidence) confidence = o.logit;
      if (opinion === null || o.weight > opinion.weight) { opinion = o; opinionFrom = h.from; }
    }
  }
  if (probed !== undefined) { probed.rules = acc.score; probed.loud = acc.loudness; probed.logit = confidence; }
  if (opinion !== null && opinion.weight > acc.score) {
    addFinding(acc, 'llm.intent-model', opinion.weight - acc.score,
      'learned model' + opinionFrom + (opinion.cues.length !== 0 ? ': ' + opinion.cues.join(', ') : ''));
  }

  return { score: acc.score, findings: acc.findings, bytes: body.length, truncated };
}

module.exports = {
  SIGNALS: ALL_SIGNALS, ENGLISH_SIGNALS: SIGNALS, MULTILINGUAL, META,
  scanInput, traceRules, setRuleCaps, probe, despace, unhomoglyph, unleet, rot13, decodeCandidates, inCodeContext, inQuoted, inMetaContext,
  TAG_CHARS, FLAG_BASE, BIDI, ZERO_WIDTH, JOINER_IN_WORD, HOMOGLYPHS, DEFAULT_MAX_BYTES
};
