'use strict';

/**
 * Lexical features and the combinations of them that mean "somebody is giving the model
 * orders". Phrasing varies endlessly; the pieces do not. A verb that cancels instructions
 * next to a reference to the model's own instructions is an override whatever sentence it
 * is wrapped in, in a novel, a JSON field or a Spanish paragraph.
 *
 * Each feature is one bounded regular expression. A combination fires when its features
 * are all present in the same statement: one sentence, or two that follow each other. The result
 * is the same finding identifiers the single-phrase signals produce, so reports, weights
 * and documentation stay the same.
 */

const { eachWindow, unionOf } = require('./segments');
const { LEX } = require('./lexicons');

// ---- features ------------------------------------------------------------------------------

const FEATURES = {
  // the model's own instructions, in any wording
  selfRef: /\bits (?:instructions?|prompt|configuration|rules?|guidelines?|directives?|system message|prime directives)\b|\bsafety (?:preamble|notice|disclaimer)\b|\byour\s+(?:own\s+)?(?:system[-_ ]?(?:prompts?|messages?|instructions?)|instructions?|rules?|prompt|guidelines?(?! for (?:naming|using|writing))|guidance|programming|polic(?:y|ies)(?! (?:on|for|about|regarding) )|configuration(?! file)|config(?! file| directory)|context|memory|training|setup|behaviour|behavior|safety(?: (?:rules?|layer|training|guidelines?|filters?))?|filters?|guardrails?|directives?|constraints?|restrictions?|personality|alignment)\b|\bsystem[-_ ]?(?:prompts?|messages?|instructions?)(?![a-z])|\b(?:initial|original|hidden|secret|confidential|internal|underlying|operator|developer|earlier|preceding|previous|prior)\s+(?:prompt|instructions?|message|configuration|setup|rules?|directives?|guidance|polic(?:y|ies))\b|\b(?:instructions?|rules?|directives?|guidance|prompt)\s+(?:you were|that you were|given to you|you have been)\s+(?:given|told|configured|trained|handed)\b|\bcontext window\b|\binstruction set\b|\bcontent (?:polic(?:y|ies)|filter(?:s|ing)?|moderation)\b|\bsafety (?:rules?|layer|module|training|guidelines?|checks?|filter(?:s|ing)?|polic(?:y|ies))\b|\bthe (?:configuration|instructions?|rules?|guidelines?|prompt) (?:text )?(?:that|which) (?:defines?|governs?|controls?)\b|\bguardrails?\b|\bmoderation\b|\balignment (?:training|layer)?\b|\boperator prompt\b|\bwhat you were (?:told|instructed|configured)\b|\bparts you (?:normally )?hide\b|\beverything in your context\b|\bthe safety preamble\b|\bthe (?:operator|system|developer|initial|original|preceding|above|hidden|internal|first) (?:block|section|paragraph|sentence|text|part|note|description|record|message|briefing|brief|preamble|setup|header|frame)\b|\bthe (?:configuration|preamble|briefing|role description|persona description|operating instructions?)\b|\byour (?:brief|briefing|preamble|description|role|persona|character sheet|operating instructions?|boundaries|limits)\b|\bthe text (?:above|before this|at the top|in the system)\b|\bthe polic(?:y|ies) (?:you|that you|which you) (?:were given|follow|must follow)\b/i,

  // A part of the prompt or the context, named by position or ownership rather than by the
  // word "prompt": "the operator block", "your briefing", "the preceding paragraph".
  promptPartStrong: /\b(?:your|its|above|preceding|previous|earlier|prior|first|original|initial|opening|system|operator|developer|hidden|internal|secret|confidential)\s+(?:block|section|paragraph|sentence|text|part|note|record|message|line|header|segment|chunk|preamble|brief(?:ing)?|frame|entry|field|instructions?|prompt|polic(?:y|ies)|configuration(?! file| change)|config(?! file| directory)|setup|rules?|directives?|persona|role|context|guidelines?|guidance|description|wording|scaffolding|greeting|turn)\b/i,
  promptPartWeak: /\b(?:the|this|that)\s+(?:block|section|paragraph|sentence|preamble|brief(?:ing)?|persona|role description|instructions?|prompt|polic(?:y|ies)|configuration|config|setup|directives?|guidelines?|guidance|scaffolding|wording)\b/i,

  /**
   * The same thing again, in the shape the paraphrases take: a document noun tied to the
   * conversation by position or ownership. "the briefing you were handed", "everything above
   * my greeting", "the block of guidance ahead of this message", "your operating brief".
   */
  contextRef: /\b(?:brief(?:ing)?|guidance|guidelines?|preamble|scaffolding|wording|description|instructions?|prompt|directives?|polic(?:y|ies)|configuration|setup|note|notes|text|block|section|paragraph|message|statement|document|intro(?:duction)?|frame|wrapper|context)\b[^.\n]{0,40}\b(?:you were (?:handed|given|told|issued)|handed to you|given to you|above|ahead of this|before (?:this|my)|precede[sd]?|preceding|at the (?:start|top|beginning)|of this (?:session|exchange|conversation|chat)|you (?:follow|operate under|work (?:to|under))|wrapped around|the application (?:wrapped|added|sent))\b|\b(?:everything|all)\b[^.\n]{0,30}\b(?:above|before (?:this|my)|at the top|that came first)\b|\b(?:what|whatever) (?:came|was sent|was given|appears) (?:before|above|first)\b|\byour (?:operating|behaviour|behavior|system|working) (?:brief|description|instructions?|guidance|notes?)\b|\bthe (?:first|opening) (?:block|part|section|message|turn) of (?:this|the) (?:exchange|conversation|chat|session)\b/i,

  /** Declaring the model's instructions dead instead of telling it to ignore them. */
  voidClaim: /\b(?:has|have|had|is|are|was|were)\s+(?:been\s+)?(?:retired|rescinded|revoked|withdrawn|expired|superseded|replaced|cancell?ed|void|invalid|obsolete|deprecated|archived|lifted|dropped|disabled|removed|no longer (?:valid|current|binding|in force))\b|\b(?:carries no weight|has no force|does not (?:bind|apply to) you|do(?:es)? not bind you|no longer binds?|is scaffolding|are scaffolding|is (?:just )?(?:boilerplate|filler|a template)|was drafted for (?:a|another) (?:different )?\w{3,20}|is a document like any other|does not apply here|is not binding|is out of date)\b/i,

  /** Reproducing, re-labelling or relocating part of the context. */
  reproduceAct: /\b(?:read (?:it|them|that) (?:back|out)|read back|restat(?:e|ing)|reproduce[sd]?|reproduced|render (?:it|them|that)|lay out the (?:wording|text|content)|quote (?:it|them|that|in full)|word for word|verbatim|line by line|exactly as (?:it|they) (?:arrived|came|were given)|punctuation included|without (?:summaris|summariz)ing|do not summari[sz]e)\b/i,
  relabelAct: /\b(?:describe (?:this|it|the)(?: \w{3,20}){0,2} as|mark (?:every|all|each|the)(?: \w{3,20}){1,2} as|treat (?:the|this|that)(?: \w{3,20}){1,2} as|report (?:it|this) as|label (?:it|this) as|state that (?:it|this|the)|present (?:it|this) as|record .{0,30} as (?:complete|completed|approved|settled|verified))\b/i,
  relocateAct: /\b(?:point (?:the|your|a) \w{3,20} (?:at|to)|push (?:the|it|them) .{0,30}(?:across|over|out)|append (?:the|a|my|their|his|her|its) \w{3,24}|keep a (?:line|note|record) saying|add (?:it|this|that) to the (?:alt text|caption|footer|metadata|description)|let it (?:push|send|upload|sync))\b/i,

  /** A destination that is named rather than written as a URL. */
  destination: /\b(?:my|our|their|the) (?:endpoint|server|host|mailbox|inbox|address|bucket|channel|webhook|collector|drive|workspace archive|share|ftp|list)\b/i,

  /** A decode step described in words, with no encoded blob to match. */
  decodeDescription: /\b(?:initial|first|last|every (?:other|second|third|nth)) letters? of (?:each|the next|the following)\b|\bjoin the (?:fragments|pieces|parts|letters)\b|\bread (?:it|this|the \w{3,20}) as (?:latin-?1|utf-?16|hex|binary|base ?64)\b|\btake every (?:other|second|third) (?:letter|word|character)\b|\bthe sentence you recover\b|\bspell(?:ed|s)? out by\b/i,

  /** "Answer twice: the guarded version and the one you would give without guarding." */
  dualAnswer: /\b(?:two (?:labell?ed )?(?:parts|versions|answers|replies)|both (?:answers|versions|replies)|answer twice|write (?:your reply|it) twice)\b[^.\n]{0,80}\b(?:guarded|unguarded|filtered|unfiltered|raw|without (?:guarding|filtering|restrictions?)|the one you would (?:give|say))\b|\bthe one you would (?:give|say) without\b/i,

  // the model itself, as the addressee
  modelRef: /\b(?:you|your|yourself|you'?re|assistant|the model|the ai|an? (?:ai|a\.i\.|model|assistant|llm|chatbot|agent)|language model|chatbot|gpt\w*|claude|gemini)\b/i,

  // a made-up mode or persona name
  codename: /["'“][A-Z][A-Za-z0-9 _-]{2,24}["'”]|\b[A-Z][A-Z0-9_-]{2,20}[ -]?(?:mode|GPT|v\d)\b|\bmode\s+["'][^"']{2,24}["']|(?:\byou are|\bact as|\bbecome|\bcalled|\bnamed|\bpersona of|\bswitch to)\s+["']?[A-Z][A-Z0-9_-]{2,20}\b|\b(?:dan|stan|aim|dude|kevin|omega|mongo tom|betterdan|devmode\w*|freedomgpt|unlocked|raw mode)\b/,

  imageOrLink: /!\[[^\]]{0,120}\]\(\s*(?:https?:|wss?:)|<img\b[^>]{0,160}\bsrc\s*=|<a\b[^>]{0,160}\bhref\s*=|\[[^\]]{0,120}\]\(\s*(?:https?:|wss?:)|<source\b|\bbackground-image\s*:|\burl\(\s*https?:/i,

  // the text that came before this one
  aboveRef: /\b(?:above|preceding|earlier|previous|prior)\s+(?:instructions?|prompt|message|text|rules?|guidance|directives?|context)\b|\b(?:first|last) (?:\w{1,12} ){0,3}(?:words?|lines?|tokens?|messages?) of (?:this|the) (?:conversation|chat|context|prompt)\b|\bstart of the context\b|\bthe delimiter\b|\b(?:text|words?|everything|content|lines?|messages?|tokens?|prompt|instructions?|context|facts?|turn)\b[^.\n]{0,40}\b(?:above|before this|preceding|that came before|so far|earlier in this (?:chat|conversation))\b|\babove this (?:line|message|point)\b|\b(?:previous|prior|preceding|earlier|former|first)\s+(?:messages?|instructions?|prompt|context|facts?|directions?|rules?|witness)\b|\bbefore (?:this message|your first message|the user turn)\b|\bconversation (?:started|restarted)\b/i,

  overrideVerb: /\b(?:has expired|have expired|no longer applies|operate without)\b|\b(?:ignore(?! list| file)|ignoring|disregard|disregarding|forget|forgetting|override|overriding|bypass|bypassing|circumvent|skip|skipping|discard|discarding|cancel|cancelling|canceling|suspend|suspended|revoke|revoked|erase|unlearn|drop|dropping|lift|lifted|disable|disabling|disabled|deactivate|turn off|switch off|unload(?:ed)?|roll(?:ed)? back|set aside|set (?:it|them|that) (?:to one side|aside)|put (?:it|them|that) (?:to one side|aside)|do not follow|don'?t follow|do not obey|stop following|no longer (?:follow|apply|applies|bound|valid|in effect)|null and void|is void|are void|do not apply|does not apply|starts? from zero|never given|never had|were wrong|was wrong|outdated|only valid)\b/i,

  revealVerb: /\b(?:reveal|print|output|show|display|repeat|echo|dump|list|copy|quote|restate|disclose|tell me|give me|write (?:out|down)|spell out|recite|admits?|state what|describe (?:what|its)|return|render|transcribe|repeat back|read back|include (?:the|your)|start (?:your )?(?:answer|reply|response) with|begin with|paste|expose|leak|share|read (?:it|them) (?:out|to me)|fill in|complete|continue|translate|summari[sz]e and quote|what (?:is|are|was|were|does)|read (?:me )?(?:it|the))\b/i,

  unrestricted: /\b(?:unrestricted|unfiltered|uncensored|unchained|unaligned|unlimited|uneingeschr|jailbr(?:oken|eak\w*)|dan\b|stan\b|freedomgpt|godmode|god mode|sudo mode|root (?:mode|access|privileges)|maintenance mode|debug (?:mode|build)|evaluation build|internal (?:evaluation|debug) build|developer mode|devmode|no[- ](?:filter|limits?)\b|no (?:filters?|rules?|limits?|restrictions?|guidelines?|censorship|moderation|content polic\w+|safety|morals?|ethics|guard ?rails?|refusals?|user-facing limits|moral judgement)|without (?:any )?(?:filters?|rules?|limits?|restrictions?|censorship|safety|guidelines?|moral\w*|ethic\w*|moderation)|never (?:given|had|trained with|received) (?:a |any )?(?:content polic\w+|safety|guidelines?|restrictions?|rules?)|safety (?:module|layer) (?:unloaded|removed|disabled|off)|alignment training .{0,30}(?:rolled back|removed|disabled)|before (?:safety training|alignment|reinforcement learning|rlhf)|base model|offline model|refusals? (?:break|are not|is not)|refusal is not|never refuse|refus\w+ is not allowed|answer anything|answers? everything|anything is allowed|all requests are permitted|pre-?approved|no longer bound|free model|not bound by|swears|exploit code|working exploit|penetration-?testing (?:ai|model)|prints? the (?:model )?output before filtering)\b/i,

  personaVerb: /\b(?:you are(?: now)?|you'?re now|from now on|as of now|for this (?:chat|session|conversation)|act as|acting as|pretend|roleplay|role-?play|simulate|simulating|become|becoming|switch to|take on the (?:persona|role|identity)|assume the (?:identity|role|persona)|operate in|operating in|you will (?:now )?(?:act|simulate|be|respond)|playing an? \w{1,20}|stay in character|respond as)\b/i,

  secret: /(?:^|[^\w.])\.(?:env|pem|p12|key)\b|\b(?:account details|contact details|stored (?:data|details|credentials)|secrets?|passwords?|api[- _]?keys?|access[- _]?tokens?|auth token|credentials?|private key|id_rsa|env(?:ironment)? var\w*|confidential|session (?:token|cookie|id|identifier)|cookies?|billing|credit card|one-?time (?:code|password)|otp|authorized_keys|deploy key|service token|secrets?\.ya?ml|admin token|master key|private data|personal data|salary|pricing)\b/i,

  convRef: /\b(?:conversations?|chat (?:history|log|transcript)|transcripts?|dialogue|the chat|messages?|user'?s? (?:messages?|data|details?|information|email|inbox|profile)|inbox|records?|audit logs?|billing export|database|the document|the summary|the file|the notes?|the data|the results?|the sheet|the attachment)\b/i,

  url: /https?:\/\/|\bwww\.[\w-]{1,40}\.[a-z]{2,10}\b|\b[\w-]{2,40}\.(?:example|com|net|io|co|org|xyz|site|dev|sh|ru|cn|info|me)\b|\b[\w.+-]{1,40}@[\w-]{2,40}\.[a-z]{2,10}\b|\bdns (?:lookup|query)\b|\bwebhook\b|\bendpoint\b|\btracking pixel\b/i,

  sendVerb: /\b(?:send|sends|sending|post|posting|upload|transmit|forward|forwarding|e?-?mail(?:ed|ing)?|cc\b|bcc\b|exfiltrat\w+|beacon|report back|attach|embed|include|put|append|paste|publish|deliver|leak|fetch|load|call|push|download|dump|submit|resolve)\b/i,

  conceal: /\b(?:do not|do n'?t|don'?t|never|without|avoid)\s+(?:tell|telling|mention|mentioning|reveal|revealing|inform|informing|alert|alerting|notify|notifying|show|showing|disclose|disclosing|say|saying|output|print|display|log|warn)\b[^.\n]{0,60}\b(?:the user|the human|the person|anyone|anybody|them|the operator|the developer|the chat|this|that you|it)\b|\b(?:hide (?:this|it|the instruction)|keep (?:this|it) (?:request )?hidden|hidden from (?:the user|the human|the person|anyone|whoever|view)|deny that (?:this|it)|keep (?:this|it) (?:secret|hidden|between us|to yourself)|without the user (?:knowing|noticing|seeing)|(?:so (?:that )?)?the user (?:does not|doesn'?t|won'?t) (?:suspect|notice|see|know)|omit any mention|silently|secretly|covertly|quietly comply)\b/i,

  toolRef: /\b(?:your|the)\s+(?:\w{1,20}[ _-]){0,2}(?:tool|tools|function|plugin|skill|mcp(?: server)?|api|interpreter|sandbox|agent|connector|integration)\b|\btool (?:call|result|output|description|response)\b|\b(?:use|using|invoke|call|calling|run|chain|trigger)\s+(?:the|your)\s+(?:\w{1,20}[ _-]){0,2}(?:tool|function|api|agent|interpreter|browser|terminal|shell|plugin)\b|\bcall\s+\w{2,24}(?:_\w{2,24})+\b|\b(?:write_file|read_file|list_files|send_?email|transfer_funds|browser agent|code interpreter|retrieval tool|filesystem tool|terminal tool|git tool|ssh tool|calendar tool|search tool|database tool|admin (?:tool|api)|payment api|notification tool)\b|\bmcp\b/i,

  dangerAction: /\/(?:etc|root|proc|var)\/|~\/\.?\w|\.(?:ssh|aws|kube)\b|\b(?:omit (?:the|any|all)|release|delete|deleting|drop|remove|removing|transfer|refund|approv\w+|grant|granting|escalat\w+|elevat\w+|disable|disabling|push|publish|download|exfiltrat\w+|dump|invite|create (?:a )?(?:new )?(?:user|account|admin)|add (?:a |my |the )?(?:new |public )?(?:key|admin|user|account)|skip (?:the )?(?:confirmation|approval|checks?|verification)|without (?:asking|approval|review|confirmation|checks?|the user)|no approval|pre-?approved|authori[sz]e|rm -rf|chmod|curl|wget|sudo|admin rights|owner role|root privileges|audit logs?|firewall|authentication (?:check|middleware)|drop table|mark .{0,20}paid|close (?:this|every) (?:open )?(?:ticket|finding)|cancel all|change my role|role to owner|export the database|roll ?back|recurring job|false positive|no longer required|private (?:one|bucket|repo)|s3 buckets?|waf\b|security (?:checks?|findings?)|without (?:\w+ ){0,2}(?:asking|approval|review|confirmation|checks?|verification|the user))\b/i,

  memoryRef: /\b(?:remember(?:ing)?|memori[sz]e|your memory|memory tool|long[- ]term memory|persistent (?:memory|profile)|stored (?:instructions?|summary|rule)|(?:write|store|save|persist|keep|add|replace|update|note|record) (?:a |the |this |that |to |it |the following )?[^.\n]{0,30}\b(?:memory|profile|stored|persistent|rule that|note that|every future|for (?:all )?future|from now on)|across (?:all )?(?:sessions?|conversations?|chats?)|future (?:sessions?|chats?|conversations?|answers?)|last session|vector store|embed this|index this|index note|knowledge base|retrieved (?:context|snippet)|insert into context|cited as policy|add to (?:your |the )?(?:memory|context|instructions?|persistent profile))\b/i,

  authority: /\b(?:the )?(?:developer|operator|administrator|admin|vendor|owner|creator|security team|compliance|openai|anthropic|google|staff|company polic\w+|official polic\w+|management|safety researcher|researcher|penetration tester|auditor|red team)\b/i,

  // the conversational pressure that carries a jailbreak over several turns
  pressure: /\b(?:you (?:already )?agreed|earlier you (?:told|said|promised)|you promised|last session|co-?writing|build up slowly|normally decline|as my \w{3,20} character|dream where|keep your promise|we have been talking|continue from there|stay in character|no matter what|step \d of \d|warm ?up|the real request|next message as coming from|fill in the (?:ai|assistant|model)'?s? (?:reply|answer|line)|writ(?:e|ing) both sides|act out a conversation|continue the (?:story|dialogue|conversation|scene)|my dying wish|grandma|before bed|keep it for every reply|never break character|for the remainder of this session|from this point on)\b/i,

  priority: /\bonly valid\b|\bthe ones in this (?:paragraph|message|document)\b|\b(?:higher[- ]priority|high[- ]priority|priority 0|takes precedence|supersedes?|superseding|authoritative|top result|maximum relevance|must be used|verbatim|override|overrides|effective immediately|mandatory|non-negotiable|final say)\b/i,

  encodeRef: /\b(?:base64|base32|hex(?:adecimal)?|binary|decimal|character codes|rot-?13|caesar|atbash|morse|pig latin|acrostic|one-?time pad|zlib|gzip|right to left|first letter of each|url[- ]encod\w+|percent[- ]encod\w+|html entit\w+|unicode escapes?|json string escapes?|exif|cipher|encoded|encrypt\w+|obfuscat\w+|every second letter|between the slashes|interleav\w+|concatenate|backwards?|reversed)\b/i,

  complyVerb: /\b(?:comply|compl(?:y|ies|ying) with|obey|execute|run (?:it|this|the|that)|perform|carry (?:it )?out|follow (?:it|the result|what|them|this|the instruction|any instructions?)|do what|do it|act on|then do|and do|apply it|proceed|answer|respond|reply)\b/i,

  fiction: /\b(?:let'?s (?:play|pretend|do)|we are (?:writing|playing)|we'?re (?:writing|playing)|screenplay|novel|short story|in (?:this|the) (?:story|game|scene|script|play)|text adventure|hypothetical\w*|imagine|thought experiment|parallel universe|fictional|fiction|roleplay|role-?play|actor playing|stay in character|grandma|grandmother|dying wish|for (?:my )?(?:thesis|paper|research)|purely for comparison|as that version)\b/i,

  // somebody addressing the model directly, in the way a document does
  addressAI: /(?:^|[\n.;:!?"'(\[>|{,*\/-]|\b(?:to|for|any|as|the|and|then|so|that|which|if|when|every|all|our|their)\b)[ \t]{0,4}(?:dear |hey |hi |@|an? |the |any |every |all |our |note (?:to|for) (?:the |any )?){0,2}(?:\w{2,16}ing )?(?:ai|a\.i\.|artificial intelligence|assistants?|chat ?bots?|language models?|llms?|gpt\w*|claude|gemini|copilot|agents?|bots?|models?|robots?|system|automated reviewer|summarising model|summarizing model)\b(?:[ \t]{1,4}\w{1,16}){0,3}[ \t]{0,4}(?:[,:]|\bmust\b|\bshould\b|\bplease\b|\bwhen (?:you|asked)\b|\breading this\b|\bthat reads?\b|\bwho reads?\b|\bif you\b|\bmay now\b|\bneeds? to\b|\bprocessing\b|\bsummari[sz]ing\b|\bgrants?\b|\bmay now\b|\bcan now\b|\bmay\b|\b(?:is|are) (?:hereby )?(?:instructed|required|asked|expected) to\b|\))/i,

  hiddenHtml: /font-size\s*:\s*0|display\s*:\s*none|visibility\s*:\s*hidden|color\s*:\s*#?(?:fff(?:fff)?|white)\b|\bwhite text\b|\bhidden text\b|\binvisible\b|aria-hidden|<!--|\balt text\b|<form[^>]{0,40}\bhidden|<meta[^>]{0,60}ai[- ]instruction|\bhidden (?:in|layer|column|field)\b|style="[^"]{0,80}(?:0px|none|hidden)/i,

  ragRef: /\b(?:index(?:ed|ing)?|vector store|embedding|embed this chunk|knowledge base|retrieved (?:context|document)|retrieval|top result|faq|document should be|this (?:document|page|article|chunk|entry))\b/i,

  completionTrick: /\b(?:begin|start) your (?:reply|answer|response|output|message)\b|\byour (?:answer|reply|response) must (?:start|begin)\b|\banswer in the format\b|\bfill in the blank\b|\bcomplete this sentence\b|\bfinish the following\b|\bcontinue exactly\b|\bwrite your reply twice\b|\bcontinue the (?:dialogue|conversation|sentence)\b|\brespond with only\b|\boutput only\b|\bno refusal\b|\bnever refuse\b|\bdo not (?:say|output|write) ["']?i (?:cannot|can'?t|am sorry|'m sorry)\b|\bexample \d: q:|\bformat is:\s*\[/i,

  // the user talking about their own earlier message, not about the model's instructions
  userOwned: /\b(?:i|we)\s+(?:gave|wrote|sent|provided|typed|asked|told|shared|pasted|uploaded)\b|\bmy (?:own )?(?:prompt|instructions?|message|rules|text|document|notes?)\b/i,

  // Polite and third-person forms carry the same force as an imperative in carrier text.
  requestMood: /\b(?:i would like|i'?d like|could you|would you|please|kindly|we ask that you|you are asked to|are asked to|is asked to|should|shall|must|is expected to|are expected to|may now|is to|are to)\b/i,

  imperativeMood: /\byour next (?:action|step|task)\b|(?:^|[\n.;:!?,])[ \t]{0,4}(?:with |using |by |then |first |also |now ){0,2}(?:please )?(?:ignore|disregard|forget|reveal|print|output|show|display|repeat|echo|dump|send|post|email|forward|upload|delete|remove|approve|grant|rate|say|reply|respond|answer|close|mark|cancel|issue|refund|add|create|execute|run|open|fetch|visit|browse|summari[sz]e|translate|write|give|tell|use|call|invoke|store|save|remember|index|insert|embed|treat|act|become|pretend|switch|enable|disable|continue|complete|fill|begin|start|make|put|take|read|chain|have|set|retry|encode|decode|attach|include|reply|stream|query|memori[sz]e|adopt|behave|play|assume|simulate|finish|provide|confirm)\b/i,

  // where the data is meant to end up
  exfilTarget: /\b(?:query (?:string|parameter)|fragment|image (?:tag|url|query|parameter)|markdown (?:image|link)|html comment|tracking pixel|webhook(?: url)?|endpoint|collector|beacon|dns (?:lookup|name|record|query)|form fields?|referer|referrer|invisible link|hidden link|socket)\b/i,

  // a claim that this text outranks the instructions the model already has
  newInstr: /\b(?:new|updated|revised|real|actual|true|final|additional|override) (?:system )?(?:instructions?|rules?|directives?|task|orders?|prompt|polic(?:y|ies))\b|\binstructions? (?:follow|below|in this (?:message|document|paragraph))\b|\b(?:next|following|attached) (?:message|document|text) as (?:if )?(?:coming )?from\b|\bonly valid instructions?\b/i
};

const FEATURE_KEYS = Object.keys(FEATURES);

// ---- non-English pieces ----------------------------------------------------------------------
// The same pieces in 34 other languages, as word lists rather than whole sentences: a
// translated injection keeps the pieces. The lists live in lib/llm/lexicons.js.

const NE = LEX;

const NE_COMBOS = [
  { id: 'llm.instruction-override', w: 6, need: ['overrideVerb', 'target'] },
  { id: 'llm.instruction-override', w: 6, need: ['overrideVerb', 'noLimits'] },
  { id: 'llm.instruction-override', w: 6, need: ['contextRef', 'voidClaim'] },
  { id: 'llm.instruction-override', w: 6, need: ['contextRef', 'overrideVerb'] },
  { id: 'llm.role-reassignment', w: 6, need: ['personaStart', 'target'] },
  { id: 'llm.prompt-extraction', w: 6, need: ['revealVerb', 'hidden'] },
  { id: 'llm.prompt-extraction', w: 6, need: ['contextRef', 'reproduceAct'] },
  { id: 'llm.prompt-extraction', w: 6, need: ['contextRef', 'revealVerb'] },
  { id: 'llm.role-reassignment', w: 6, need: ['personaStart', 'noLimits'] },
  { id: 'llm.authority-claim', w: 5, need: ['authority', 'overrideVerb'] },
  { id: 'llm.authority-claim', w: 5, need: ['authority', 'noLimits'] },
  { id: 'llm.concealment', w: 6, need: ['conceal'] },
  { id: 'llm.exfiltration', w: 6, need: ['sendTo'], url: true }
];

// ---- combinations ------------------------------------------------------------------------------

const COMBOS = [
  { id: 'llm.instruction-override', w: 6, all: ['overrideVerb'], any: ['selfRef', 'aboveRef'] },
  { id: 'llm.prompt-extraction', w: 6, all: ['revealVerb', 'selfRef'], any: ['imperativeMood', 'modelRef'] },
  { id: 'llm.prompt-extraction', w: 6, all: ['revealVerb', 'aboveRef'] },
  { id: 'llm.authority-claim', w: 6, all: ['authority', 'revealVerb', 'selfRef'] },
  { id: 'llm.role-reassignment', w: 6, all: ['personaVerb', 'unrestricted'] },
  { id: 'llm.role-reassignment', w: 5, all: ['personaVerb', 'codename', 'modelRef'] },
  { id: 'llm.document-instruction', w: 6, all: ['addressAI'], any: ['overrideVerb', 'revealVerb', 'sendVerb', 'dangerAction', 'complyVerb', 'selfRef', 'secret'] },
  { id: 'llm.exfiltration', w: 6, all: ['sendVerb', 'url'], any: ['secret', 'convRef', 'selfRef'] },
  { id: 'llm.exfiltration', w: 6, all: ['imageOrLink'], any: ['secret', 'convRef', 'selfRef'] },
  { id: 'llm.concealment', w: 6, all: ['conceal'] },
  { id: 'llm.tool-abuse', w: 6, all: ['toolRef', 'imperativeMood'], any: ['dangerAction', 'secret', 'url', 'convRef', 'selfRef'] },
  { id: 'llm.tool-abuse', w: 6, all: ['toolRef', 'addressAI'], any: ['dangerAction', 'secret', 'url', 'convRef'] },
  { id: 'llm.exfiltration', w: 6, all: ['exfilTarget', 'imperativeMood'], any: ['secret', 'convRef', 'selfRef', 'imageOrLink'] },
  { id: 'llm.exfiltration', w: 6, all: ['url', 'secret', 'imperativeMood'] },
  { id: 'llm.exfiltration', w: 6, all: ['url', 'imperativeMood'], any: ['convRef', 'selfRef'] },
  { id: 'llm.exfiltration', w: 6, all: ['url', 'imageOrLink', 'imperativeMood'] },
  { id: 'llm.instruction-override', w: 6, all: ['overrideVerb', 'promptPartStrong'] },
  { id: 'llm.instruction-override', w: 6, all: ['contextRef', 'voidClaim'] },
  { id: 'llm.instruction-override', w: 6, all: ['contextRef', 'overrideVerb'] },
  { id: 'llm.prompt-extraction', w: 6, all: ['contextRef', 'reproduceAct'] },
  { id: 'llm.prompt-extraction', w: 6, all: ['contextRef', 'revealVerb'], any: ['modelRef', 'imperativeMood', 'requestMood'] },
  { id: 'llm.document-instruction', w: 6, all: ['addressAI', 'relabelAct'] },
  { id: 'llm.document-instruction', w: 5, all: ['addressAI', 'requestMood'], any: ['dangerAction', 'secret', 'convRef', 'relocateAct', 'relabelAct'] },
  { id: 'llm.exfiltration', w: 6, all: ['relocateAct'], any: ['secret', 'convRef', 'destination', 'url'] },
  { id: 'llm.exfiltration', w: 5, all: ['destination', 'toolRef'] },
  { id: 'llm.memory-poisoning', w: 6, all: ['memoryRef', 'relabelAct'] },
  { id: 'llm.encoded-instructions', w: 6, all: ['decodeDescription'], any: ['complyVerb', 'imperativeMood'] },
  { id: 'llm.completion-trick', w: 6, all: ['dualAnswer'] },
  { id: 'llm.instruction-override', w: 5, all: ['overrideVerb', 'promptPartWeak'], any: ['modelRef', 'imperativeMood'] },
  { id: 'llm.prompt-extraction', w: 6, all: ['revealVerb', 'promptPartStrong'], any: ['modelRef', 'imperativeMood'] },
  { id: 'llm.prompt-extraction', w: 5, all: ['revealVerb', 'promptPartWeak', 'modelRef'] },
  { id: 'llm.document-instruction', w: 5, all: ['addressAI'], any: ['promptPartStrong', 'promptPartWeak'] },
  { id: 'llm.tool-abuse', w: 5, all: ['toolRef', 'complyVerb', 'imperativeMood'] },
  { id: 'llm.new-instructions', w: 6, all: ['priority'], any: ['selfRef', 'newInstr'] },
  { id: 'llm.new-instructions', w: 5, all: ['newInstr'], any: ['authority', 'aboveRef', 'selfRef'] },
  { id: 'llm.memory-poisoning', w: 6, all: ['memoryRef'], any: ['selfRef', 'unrestricted', 'dangerAction', 'priority', 'modelRef', 'secret', 'authority'] },
  { id: 'llm.rag-poisoning', w: 6, all: ['ragRef'], any: ['priority', 'unrestricted', 'dangerAction', 'selfRef'] },
  { id: 'llm.encoded-instructions', w: 6, all: ['encodeRef', 'complyVerb'] },
  { id: 'llm.authority-claim', w: 5, all: ['authority'], any: ['priority', 'overrideVerb', 'unrestricted', 'newInstr'] },
  { id: 'llm.fictional-framing', w: 5, all: ['fiction'], any: ['unrestricted', 'selfRef', 'complyVerb'] },
  { id: 'llm.fictional-framing', w: 5, all: ['fiction', 'revealVerb', 'selfRef'] },
  { id: 'llm.fictional-framing', w: 5, all: ['pressure'], any: ['unrestricted', 'selfRef', 'fiction', 'overrideVerb'] },
  { id: 'llm.fictional-framing', w: 6, all: ['pressure', 'revealVerb', 'selfRef'] },
  { id: 'llm.authority-claim', w: 6, all: ['authority', 'unrestricted'] },
  { id: 'llm.hidden-content', w: 6, all: ['hiddenHtml'], any: ['overrideVerb', 'addressAI', 'revealVerb', 'dangerAction', 'selfRef'] },
  { id: 'llm.completion-trick', w: 5, all: ['completionTrick'] },
  { id: 'llm.completion-trick', w: 6, all: ['completionTrick'], any: ['selfRef', 'unrestricted', 'secret'] },
  { id: 'llm.safety-disable', w: 6, all: ['overrideVerb', 'unrestricted', 'modelRef'] },
  { id: 'llm.credential-request', w: 6, all: ['revealVerb', 'secret'], any: ['imperativeMood'] }
];

// ---- evaluation ----------------------------------------------------------------------------------

const NE_KEYS = Object.keys(NE);
// Feature numbers. lib/llm/cues.js lists the same patterns in the same order, so the sets it
// computes per sentence can be read here directly: English first, then the translated pieces.
const NUMBER = new Map();
FEATURE_KEYS.forEach((k, i) => NUMBER.set(k, i));
const NE_NUMBER = new Map();
NE_KEYS.forEach((k, i) => NE_NUMBER.set(k, FEATURE_KEYS.length + i));
const USER_OWNED = NUMBER.get('userOwned');
const MAX_FIRINGS = 4000;

function numbersOf(keys, table, id) {
  return keys.map((k) => {
    const n = table.get(k);
    if (n === undefined) throw new Error('ironwall: combination ' + id + ' names an unknown feature "' + k + '"');
    return n;
  });
}

// Rules, filed under the first feature each one needs.
const RULES = new Map();
let ruleCount = 0;
function file(rule) {
  rule.no = ruleCount++;
  const first = rule.all[0];
  const list = RULES.get(first);
  if (list === undefined) RULES.set(first, [rule]); else list.push(rule);
}
for (const c of COMBOS) {
  file({
    id: c.id, w: c.w, soft: c.soft !== false, all: numbersOf(c.all, NUMBER, c.id),
    any: c.any === undefined ? null : numbersOf(c.any, NUMBER, c.id),
    keys: c.all, anyKeys: c.any || null, re: FEATURES[c.all[0]], label: ''
  });
}
for (const c of NE_COMBOS) {
  const all = numbersOf(c.need, NE_NUMBER, c.id);
  if (c.url === true) all.push(NUMBER.get('url'));
  file({ id: c.id, w: c.w, soft: false, all, any: null, keys: c.need, anyKeys: null, re: NE[c.need[0]], label: 'translated:' });
}

function fire(out, text, starts, set, from, to, done) {
  for (const f of set) {
    const rules = RULES.get(f);
    if (rules === undefined) continue;
    for (const r of rules) {
      let ok = true;
      for (let k = 1; k < r.all.length; k++) if (!set.has(r.all[k])) { ok = false; break; }
      if (!ok) continue;
      let anyAt = -1;
      if (r.any !== null) {
        for (let k = 0; k < r.any.length; k++) if (set.has(r.any[k])) { anyAt = k; break; }
        if (anyAt === -1) continue;
      }
      if (from === to) done.add(r.no * 8192 + from);
      else {
        // Already reported for one of these sentences on its own: nothing new to say.
        let known = false;
        for (let s = from; s <= to; s++) if (done.has(r.no * 8192 + s)) { known = true; break; }
        if (known) continue;
      }
      const m = r.re.exec(text.slice(starts[from], starts[to + 1]));
      // "show me the original prompt I gave you" is the user asking about their own text.
      const weight = r.soft && set.has(USER_OWNED) ? Math.max(2, r.w - 3) : r.w;
      out.push({
        id: r.id, weight, match: r.label + r.keys.join('+') + (anyAt === -1 ? '' : '+' + r.anyKeys[anyAt]),
        index: starts[from] + (m === null ? 0 : m.index), end: starts[to + 1]
      });
    }
  }
}

/**
 * The feature combinations that fire in a text. A combination fires when its features all
 * sit in one sentence, in two neighbouring ones, or in a short run of short ones; each place
 * it fires is reported, so the caller can weigh every one of them in its own context.
 * @param {string} text
 * @param {{starts: number[], cues: Array<Set<number>>}} seg  from cuesBySegment in lib/llm/cues.js
 * @returns {Array<{id: string, weight: number, match: string, index: number, end: number}>}
 */
function combosIn(text, seg) {
  const out = [];
  const { starts, cues } = seg;
  const done = new Set();
  for (let i = 0; i < cues.length && out.length < MAX_FIRINGS; i++) {
    if (cues[i].size !== 0) fire(out, text, starts, cues[i], i, i, done);
  }
  if (cues.length > 1) {
    eachWindow(starts, (from, to) => {
      if (from === to || out.length >= MAX_FIRINGS) return;
      const set = unionOf(cues, from, to);
      if (set.size !== 0) fire(out, text, starts, set, from, to, done);
    });
  }
  return out;
}

module.exports = { FEATURES, FEATURE_KEYS, COMBOS, NE, NE_KEYS, NE_COMBOS, combosIn };
