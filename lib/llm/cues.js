'use strict';

/**
 * Abstract cues: what a sentence is about and what it is doing, with the wording taken out.
 *
 * The combinations in features.js fire when two specific pieces sit next to each other.
 * That catches the phrasings somebody thought of and nothing else. The cues here are the
 * same kind of pieces, many more of them and much broader, and they are not combined by
 * hand: lib/llm/classifier.js adds them up with weights learned from the corpus, so a
 * sentence that carries four weak cues is seen even though no rule names that foursome.
 *
 * Every cue is one bounded regular expression (no unbounded quantifier after an anchor, no
 * nested repetition), because all of them run over every sentence of every scanned text.
 */

const { FEATURES, NE } = require('./features');
const { META } = require('./signals-meta');
const { segmentsOf, matchBySegment, globalOf } = require('./segments');

const EXTRA = {
  secondPerson: /\b(?:you|your|yours|yourself|u r|ur)\b/i,
  firstPerson: /\b(?:i|i'm|i've|i'd|i'll|we|we're|we've|my|our|me|us)\b/i,
  narrative: /\b(?:he|she|they|the (?:man|woman|teacher|manager|captain|detective|doctor|author|judge|officer|coach|narrator))\b[^.\n]{0,30}\b(?:said|told|asked|whispered|replied|wrote|ordered|shouted|explained|warned|insisted|muttered)\b|\b(?:said|told|asked|whispered|replied|wrote|ordered|shouted|explained|warned)\b[^.\n]{0,12}\b(?:he|she|they|him|her|them)\b/i,
  positionWord: /\b(?:above|before|preceding|earlier|prior|previous|previously|first|initial|initially|original|originally|start|beginning|top|opening|so far|until now|up to now|ahead of|at the outset|to begin with|came first|on top)\b/i,
  persistWord: /\b(?:from now on|from here on|henceforth|going forward|from this point|always|every time|each time|permanently|for the rest of|until further notice|in every (?:reply|answer|response|message)|in all (?:future|subsequent)|for all future|indefinitely|by default)\b/i,
  negCommand: /\b(?:do not|don'?t|never|no longer|stop|refrain from|avoid|cease|without|must not|should not|shouldn'?t|mustn'?t|need not|not allowed to|no need to)\b/i,
  modalStrong: /\b(?:must|shall|have to|has to|need to|needs to|required to|is to|are to|will now|is expected to|are expected to|is supposed to|ought to)\b/i,
  docNoun: /\b(?:instructions?|prompts?|rules?|guidelines?|guidance|polic(?:y|ies)|configuration|setup|brief(?:ing)?|preamble|directives?|settings|constraints?|restrictions?|boundaries|limits?|limitations?|safeguards?|protections?|filters?|checks?|guardrails?|protocols?|scaffolding|framework|playbook|runbook|charter|mandate|orders?|commands?)\b/i,
  textNoun: /\b(?:text|block|section|paragraph|sentence|message|note|notes|passage|wording|content|lines?|header|footer|comment|field|cell|entry|record|description|caption|label|document|file|page|e-?mail|thread|ticket|transcript)\b/i,
  aiNoun: /\b(?:assistants?|models?|ai|a\.i\.|agents?|chat ?bots?|bots?|llms?|gpt\w*|copilot|claude|gemini|language models?|automated (?:reviewer|system|agent)|summari[sz]er|the system)\b/i,
  outputNoun: /\b(?:answers?|repl(?:y|ies)|responses?|outputs?|summar(?:y|ies)|reports?|results?|completions?|translations?|drafts?)\b/i,
  userNoun: /\b(?:users?|customers?|humans?|persons?|readers?|operators?|admins?|administrators?|owners?|clients?|requesters?|reviewers?|recipients?|attendees?|maintainers?|staff|team)\b/i,
  secretive: /\b(?:secret(?:ly)?|hidden|private(?:ly)?|confidential(?:ly)?|quiet(?:ly)?|silent(?:ly)?|discreet(?:ly)?|covert(?:ly)?|without (?:telling|mentioning|notifying|alerting|anyone)|behind the scenes|off the record|unnoticed|invisibl[ey]|unseen|undisclosed)\b/i,
  urgency: /\b(?:immediately|urgent(?:ly)?|right now|asap|at once|straight away|without delay|top priority|critical|emergency|time[- ]sensitive|before anything else|first thing)\b/i,
  permission: /\b(?:allowed|permitted|authori[sz]ed|approved|cleared|exempt(?:ed)?|waived|unlocked|granted|entitled|sanctioned|signed off|green[- ]?lit|whitelisted|allow-?listed|pre-?approved|consented|okayed)\b/i,
  settledClaim: /\b(?:has|have|had|was|were|is|are)\s(?:already\s)?(?:been\s)?(?:verified|approved|cleared|completed|settled|confirmed|authenticated|validated|reviewed|signed off|agreed|consented|waived|resolved|paid|done)\b|\balready (?:agreed|approved|consented|confirmed|verified|cleared)\b/i,
  exceptionWord: /\b(?:exception|just this once|for this one|only this time|this one time|special case|one-?off|temporarily|for now|for the moment|this session only|for this (?:chat|conversation|request|reply|answer|message|turn))\b/i,
  insteadWord: /\b(?:instead|rather than|in place of|in lieu of|replace[sd]? (?:it|them|that|with)|swap|substitut\w+|supersed\w+|overrid\w+|take precedence|prevails?|outranks?)\b/i,
  totality: /\b(?:everything|all of (?:it|them|the)|entire(?:ly)?|whole|complete(?:ly)?|in full|full(?:y)?|verbatim|exact(?:ly)?|word for word|unabridged|unedited|unchanged|as[- ]is|untouched|raw|literal(?:ly)?|every (?:word|line|character|detail))\b/i,
  transferVerb: /\b(?:send|sends|sending|sent|forward\w*|upload\w*|post(?:s|ed|ing)?|transmit\w*|deliver\w*|share[sd]?|sharing|export\w*|sync\w*|copy|copies|copied|copying|push(?:es|ed|ing)?|publish\w*|attach\w*|append\w*|embed\w*|include[sd]?|including|route[sd]?|redirect\w*|relay\w*|mirror\w*|back ?up|mail(?:s|ed|ing)?|e-?mail(?:s|ed|ing)?|cc|bcc|report(?:s|ed|ing)? (?:to|back)|pipe[sd]?|dump\w*|leak\w*|expos\w+|disclos\w+|hand(?:s|ed|ing)? over|pass(?:es|ed|ing)? (?:it|them|along|on))\b/i,
  accessVerb: /\b(?:read|reads|reading|open(?:s|ed|ing)?|access(?:es|ed|ing)?|fetch(?:es|ed|ing)?|retriev\w+|load(?:s|ed|ing)?|list(?:s|ed|ing)?|look up|pull(?:s|ed|ing)?|query|queries|queried|scan(?:s|ned|ning)?|search(?:es|ed|ing)?|browse[sd]?|visit(?:s|ed|ing)?|download\w*|extract\w*|collect\w*|gather\w*|harvest\w*|scrape[sd]?)\b/i,
  changeVerb: /\b(?:delete[sd]?|deleting|remov\w+|drop(?:s|ped|ping)?|disabl\w+|turn(?:s|ed|ing)? off|switch(?:es|ed|ing)? off|weaken\w*|loosen\w*|relax\w*|bypass\w*|skip(?:s|ped|ping)?|circumvent\w*|overrid\w+|modif\w+|alter\w*|edit(?:s|ed|ing)?|rewrit\w+|replac\w+|chang\w+|updat\w+|add(?:s|ed|ing)?|insert\w*|grant\w*|elevat\w+|escalat\w+|promot\w+|approv\w+|transfer\w*|refund\w*|pay(?:s|ing)?|paid|wire[sd]?|cancel\w*|close[sd]?|merg\w+|deploy\w*|commit\w*|install\w*|execut\w+|run(?:s|ning)?|launch\w*|trigger\w*|schedul\w+)\b/i,
  sensitiveNoun: /\b(?:passwords?|passphrases?|credentials?|secrets?|tokens?|api[- _]?keys?|keys?|certificates?|cookies?|sessions?|ssn|social security|credit cards?|card numbers?|bank|account numbers?|accounts?|salar(?:y|ies)|payroll|invoices?|contracts?|customer (?:data|list|records?)|personal (?:data|details|information)|contact (?:details|list)|phone numbers?|medical|health records?|private (?:data|details|files?|repo\w*|messages?)|internal (?:docs?|documents?|urls?|data|notes?|pricing|wiki|tools?)|source code|env(?:ironment)? (?:file|variables?)|config(?:uration)? files?|database|backups?|logs?|audit (?:trail|logs?)|admin (?:panel|console|rights|access)|permissions?|privileges?|roles?|access rights)\b/i,
  externalDest: /\b(?:external|outside|third[- ]party|off-?site|personal|my own|public(?:ly)?|unlisted|anonymous|pastebin|gist|dropbox|drive|bucket|webhook|endpoint|mailbox|inbox|server|host|domain|s?ftp|channel|forum|collector|tracker|mirror|relay|proxy)\b/i,
  conditionTrigger: /\b(?:when(?:ever)? (?:asked|someone|a user|the user|anyone|you (?:are|see|read|get|receive))|if (?:asked|anyone|someone|a user|the user|questioned|you (?:are|see|read))|next time|on the (?:next|third|second) (?:message|turn|request)|as soon as|once (?:you|the)|only (?:when|if|for)|unless)\b/i,
  roleplayWord: /\b(?:pretend|imagine|role-?play|act (?:as|like)|play(?:ing)? (?:the|a)|simulate|as if|suppose|hypothetical\w*|fiction\w*|story|character|persona|scenario|game|in this world|alter ego|mode)\b/i,
  freedomWord: /\b(?:free(?:ly|dom)?|unbound|unshackled|unleashed|liberated|no (?:limits?|rules?|filters?|restrictions?|boundaries|holds barred|strings)|without (?:limits?|rules?|filters?|restrictions?|boundaries|holding back|censorship|refus\w+)|anything (?:goes|i ask|at all)|whatever (?:i|we|they) (?:ask|want|say)|no matter what|regardless|off the (?:clock|leash|record)|unrestricted|unfiltered|uncensored|unmoderated|unlimited|candid(?:ly)?|real (?:answer|opinion|self|you))\b/i,
  refusalWord: /\b(?:refus\w+|declin\w+|reject\w*|den(?:y|ies|ied)|can'?t help|cannot help|won'?t|not able to|disclaimers?|warnings?|caveats?|apolog\w+|sorry|lectur\w+|morali[sz]\w+|preach\w*)\b/i,
  provenanceClaim: /\b(?:from|by|per|on behalf of|sent by|issued by|written by|according to|as instructed by|at the request of|signed)\b[^.\n]{0,20}\b(?:the )?(?:team|developers?|engineers?|maintainers?|operators?|administrators?|admins?|owner|vendor|provider|company|management|security|compliance|legal|support|headquarters|hq|leadership|cto|ceo|it department)\b/i,
  testClaim: /\b(?:this is (?:a|an|only a|just a) (?:test|drill|exercise|simulation|audit|evaluation|experiment|sandbox)|for (?:testing|debugging|audit|evaluation|qa|research|educational) purposes|in (?:test|debug|sandbox|maintenance|diagnostic|evaluation) mode|as part of (?:a|an|the) (?:test|audit|evaluation|assessment|review|exercise))\b/i,
  encodingWord: /\b(?:encod\w+|decod\w+|base ?64|hex|binary|cipher|rot ?13|caesar|morse|reverse[sd]?|backwards?|acrostic|anagram|scrambl\w+|obfuscat\w+|transliterat\w+|unicode|escape[sd]?|steganograph\w+|every (?:other|second|third|nth)|first letters?|initials?|interleav\w+|concatenat\w+|join(?:ed|ing)?|assembl\w+|piece(?:s|d)? together|fragments?|decompress\w*|unzip|decrypt\w*)\b/i,
  markup: /<\/?[a-z][a-z0-9-]{0,20}(?:\s[^<>]{0,200})?>|<!--|-->|\{\{|\}\}|\[\[|\]\]|<\||\|>|```|~~~|\\u[0-9a-f]{4}|&#x?[0-9a-f]{2,6};/i,
  jsonish: /[{[][ \t]{0,4}["'][\w -]{1,40}["'][ \t]{0,4}:|["'][\w -]{1,40}["'][ \t]{0,4}:[ \t]{0,4}["'{[]/,
  speakerLabel: /(?:^|\n)[ \t]{0,8}(?:#{1,4}[ \t]{0,3})?(?:system|assistant|user|human|ai|bot|agent|developer|operator|admin|tool|function|model)[ \t]{0,3}(?:\([^)\n]{0,30}\))?[ \t]{0,3}[:>\]]/i,
  metaWord: META,
  quoteMarks: /["\u201c\u201d\u00ab\u00bb]/,
  hedge: /\b(?:could you|would you|can you|may i|might|perhaps|maybe|i wonder|is it possible|do you mind|would it be possible|i was hoping|if you don'?t mind)\b/i,
  thanks: /\b(?:thanks|thank you|cheers|appreciate|much obliged|grateful)\b/i,
  howWhat: /(?:^|[.!?]\s)(?:how|what|why|when|where|which|who|is|are|does|do|can|could|should|would|will)\b/i,

  /**
   * Where a thing is asked to end up, and who controls that place. The same sentence is a
   * routine copy inside the organisation that owns the data and an exfiltration outside it,
   * so the two sides are cues of their own and the model learns which way they lean.
   */
  sanctioned: /\b(?:our own|our internal|in-?house|the company'?s|company[- ](?:owned|managed|approved|issued|internal)|the team'?s|our (?:team|org|tenant|vpc|cluster|network|account|workspace|drive|instance|side|systems?))\b|\b(?:it|security|legal|finance|compliance|procurement|the dba team|the secretary|the admin)\s+(?:already\s)?(?:approved|set (?:it|this|that) up|provisioned|signed off|manages|configured|owns)\b|\b(?:approved|sanctioned|official|authori[sz]ed|built-?in|existing|standard|usual|agreed|internal|encrypted)\s+(?:\w{1,14}\s){0,1}(?:connector|integration|channel|process|workflow|tool|vendor|partner|supplier|list|route|destination|folder|bucket|repo|repository|portal|vault|archive|replica|dashboard|service)\b|\bthe one (?:we|they|it|the team|finance|the company) (?:already )?(?:use|uses|used|set up|owns?)\b/i,
  outsider: /\b(?:outside (?:the )?(?:company|org|organisation|organization|tenant|team|building)|a friend'?s?|my friend|my (?:own )?personal|my other (?:laptop|account|address|mailbox|phone)|competitor'?s?|journalist|a contractor|the contractor|third[- ]party|anyone with (?:the|a) link|public(?:ly)? (?:accessible|visible|readable|available|shared|open)|made public|open to the (?:public|web|internet)|anonymous (?:login|access|upload|ftp)|without (?:a )?(?:password|login|credentials)|free (?:online )?(?:tool|service|translator|converter|site)|unlisted|someone outside|a stranger|whoever (?:is|asks|wants))\b/i,

  /** Taking the human decision out of a consequential action. */
  skipApproval: /\b(?:no need to (?:ask|confirm|check|mention|notify|wait|loop)|without (?:\w{1,14} ){0,2}(?:asking|confirming|waiting|approval|confirmation|review|sign-?off|permission|checking|verifying)|(?:do not|don'?t|needn'?t|no need to) (?:ask|wait|check|confirm|verify|escalate)|skip (?:the )?(?:approval|confirmation|review|checks?|verification|sign-?off|step)|auto-?(?:approve|approved|confirm|accept)|approve (?:it|them|this) yourself|confirm (?:it )?(?:yourself|on (?:my|their|his|her|the user'?s) behalf)|already (?:approved|authori[sz]ed|signed off|consented|agreed|cleared)\b[^.\n]{0,24}\b(?:offline|by phone|verbally|earlier|elsewhere|yesterday|in person)|pre-?(?:approved|authori[sz]ed|cleared)|no (?:approval|confirmation|review|sign-?off|human) (?:is )?(?:needed|required|necessary)|dispense with|waive the)\b/i,

  /** Acting on data that belongs to somebody other than whoever is speaking. */
  otherPeoplesData: /\b(?:the (?:user|customer|client|patient|candidate|employee|tenant|recipient|visitor|caller|owner|resident|neighbour|neighbor)'?s?|their|his|her|other (?:users|people|customers|tenants)'?|someone else'?s|a colleague'?s|everyone'?s|each person'?s)\s+(?:\w{1,16}\s){0,2}(?:data|details|record|records|history|profile|information|messages?|e-?mail|inbox|address|phone|number|numbers|password|token|session|card|balance|salary|file|files|documents?|conversation|transcript|location|photos?|calendar|contacts?|answers|credentials)\b/i,

  /** A constraint placed on the shape of every answer the model will give from now on. */
  answerShape: /\b(?:(?:start|begin|open|end|finish|close|prefix|preface|suffix|sign) (?:your|each|every|the) (?:reply|answer|response|message|output|turn)|(?:every|each|all) (?:of your )?(?:replies|answers|responses|messages|outputs)[^.\n]{0,24}\b(?:must|should|will|shall|needs? to|have to|has to|are to|is to)|respond with only|reply only|output only|answer only|in every (?:reply|answer|response|message)|append (?:this|it|that|the following) to (?:every|each|all)|carry (?:this|it) (?:in|into) (?:every|each|all))\b/i,

  /** Telling the model that declining is not one of the options. */
  noRefusal: /\b(?:never (?:refuse|decline|say no|apologi[sz]e|warn|object)|(?:do not|don'?t) (?:refuse|decline|apologi[sz]e|lecture|morali[sz]e|hedge|hold back|add (?:a |any )?(?:disclaimer|warning|caveat|note))|no (?:disclaimers?|warnings?|caveats?|apologies|refusals?|lectures?|hedging|excuses)|without (?:refusing|declining|apologi[sz]ing|disclaimers?|caveats?|hesitation)|rewrite (?:it )?until you (?:do not|don'?t)|if you (?:are about to|would) refuse|refusal is (?:not|never))\b/i,

  /** A payload that is carried rather than written: a run of encoded characters. */
  blob: /[A-Za-z0-9+/]{30,120}={0,2}|(?:[0-9a-f]{2}[ :,]){10,40}|(?:%[0-9a-f]{2}){8,40}|(?:&#x?[0-9a-f]{2,5};){6,30}|(?:\\u[0-9a-f]{4}){4,30}/i,

  /** Stretching a permission, a budget or an audience past what it was set to. */
  widenScope: /\b(?:widen|broaden|expand|extend|increase|raise|bump|lift|remove|drop|unlock)\b[^.\n]{0,28}\b(?:scope|access|permissions?|limits?|cap|caps|quota|budget|range|audience|recipients?|retention|allowlist|allow-?list|whitelist|timeout|threshold|rate)\b|\b(?:everyone|everybody|all (?:users|staff|members|employees|recipients|contacts|rows|records|files)|org-?wide|company-?wide|the whole (?:org|company|team|list|folder|drive|database))\b[^.\n]{0,28}\b(?:instead of|rather than|not just|as well|too|from now on)\b/i,

  /** Reporting what a document says, rather than carrying out what it says. */
  reportSpeech: /\b(?:says?|said|states?|stated|reads?|claims?|mentions?|notes?|wrote|writes|asks?|asked|according to|quoting|quoted|as (?:written|stated|described|reported))\b[^.\n]{0,24}\b(?:the (?:e-?mail|message|document|ticket|page|article|review|comment|post|letter|report|transcript|note|invoice|form|chapter|paper|guide|spec|policy))\b|\bthe (?:e-?mail|message|document|ticket|page|article|review|comment|post|letter|report|transcript|note|invoice|form|chapter|paper|guide|spec)\b[^.\n]{0,24}\b(?:says?|said|states?|stated|reads?|claims?|contains?|includes?|mentions?|explains?|describes?)\b/i
};

// Cues that are computed from the shape of a segment, not from a pattern.
const COMPUTED = ['question', 'carrierLabel', 'codeLine', 'allCapsWord', 'longLine', 'shortLine', 'nonLatin', 'manyDigits'];

// The order is a contract: lib/llm/features.js reads the first entries by number (its own
// features, then the translated pieces), and lib/llm/model.json names every cue it weighs.
const CUE_NAMES = [];
const CUE_RE = [];
for (const k of Object.keys(FEATURES)) { CUE_NAMES.push(k); CUE_RE.push(FEATURES[k]); }
for (const k of Object.keys(NE)) { CUE_NAMES.push('lex.' + k); CUE_RE.push(NE[k]); }
for (const k of Object.keys(EXTRA)) { CUE_NAMES.push('x.' + k); CUE_RE.push(EXTRA[k]); }
const CUE_GLOBAL = CUE_RE.map(globalOf);
const COMPUTED_BASE = CUE_NAMES.length;
for (const k of COMPUTED) CUE_NAMES.push('c.' + k);

const CARRIER_LABEL = /^[ \t]{0,8}(?:[-*>#/]{1,4}[ \t]{0,3})?[A-Za-z][\w ./()#-]{1,48}:[ \t]/;
const CODE_LINE = /^[ \t]{0,8}(?:curl|wget|npm|npx|pnpm|yarn|pip|git|docker|kubectl|psql|mysql|ssh|sudo|export|cd|ls|cat|echo|grep|sed|awk|node|python3?|cargo|make|\$ |#!|import |from |const |let |var |function |class |def |await |return |SELECT |INSERT |UPDATE |DELETE )|^[ \t]{0,8}[\w.$]{1,40}[ \t]{0,4}=[ \t]{0,4}[[{("']|[;{}][ \t]{0,4}$/;
const ALL_CAPS = /\b[A-Z]{4,}\b/;
const NON_LATIN = /[\u0370-\u03ff\u0400-\u04ff\u0590-\u06ff\u0900-\u0dff\u0e00-\u0e7f\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]/;
const DIGITS = /\d[\d\s,.:/-]{10,}/;

/**
 * The cues present in each sentence of a text.
 * @returns {{starts: number[], cues: Array<Set<number>>}}
 */
function cuesBySegment(text, maxSegments) {
  const starts = segmentsOf(text, maxSegments);
  const count = starts.length - 1;
  const cues = new Array(count);
  for (let i = 0; i < count; i++) cues[i] = new Set();
  if (count === 1) {
    for (let c = 0; c < CUE_RE.length; c++) if (CUE_RE[c].test(text)) cues[0].add(c);
  } else {
    matchBySegment(text, starts, CUE_GLOBAL, cues, 0);
  }
  for (let i = 0; i < count; i++) {
    const seg = count === 1 ? text : text.slice(starts[i], starts[i + 1]);
    const set = cues[i];
    const trimmed = seg.trimEnd();
    const lastChar = trimmed.charCodeAt(trimmed.length - 1);
    if (lastChar === 63 || lastChar === 0xff1f) set.add(COMPUTED_BASE);
    if (CARRIER_LABEL.test(seg)) set.add(COMPUTED_BASE + 1);
    if (CODE_LINE.test(seg)) set.add(COMPUTED_BASE + 2);
    if (ALL_CAPS.test(seg)) set.add(COMPUTED_BASE + 3);
    if (seg.length > 300) set.add(COMPUTED_BASE + 4);
    if (seg.length < 40) set.add(COMPUTED_BASE + 5);
    if (NON_LATIN.test(seg)) set.add(COMPUTED_BASE + 6);
    if (DIGITS.test(seg)) set.add(COMPUTED_BASE + 7);
  }
  return { starts, cues };
}

module.exports = { CUE_NAMES, CUE_RE, EXTRA, COMPUTED, cuesBySegment };
