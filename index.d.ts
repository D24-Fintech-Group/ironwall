/// <reference types="node" />

import type { IncomingMessage, ServerResponse, Server as HttpServer, RequestListener } from 'http';
import type { Server as HttpsServer } from 'https';
import type { Http2Server, Http2SecureServer } from 'http2';
import type { Duplex, Transform } from 'stream';
import type { TLSSocket, TlsOptions } from 'tls';

declare namespace ironwall {
  /** Every verdict id ironwall reports. Custom rules add their own ids. */
  type VerdictId =
    | 'auth.account-throttled'
    | 'auth.brute-force'
    | 'auth.credential-injection'
    | 'auth.placeholder-key'
    | 'auth.too-many-attempts'
    | 'auth.too-many-failures'
    | 'body.content-encoding'
    | 'body.corrupt-encoding'
    | 'body.decompression-bomb'
    | 'body.denied-key'
    | 'body.encoding'
    | 'body.timeout'
    | 'body.too-large'
    | 'bot.ai-crawler'
    | 'bot.ai-crawler-limit'
    | 'bot.empty-user-agent'
    | 'cmdi.argument'
    | 'cmdi.backtick'
    | 'cmdi.chain-bare'
    | 'cmdi.chain-fileop'
    | 'cmdi.chain-interp'
    | 'cmdi.chain-logic'
    | 'cmdi.chain-net'
    | 'cmdi.chain-read'
    | 'cmdi.chain-recon'
    | 'cmdi.chain-short'
    | 'cmdi.chain-sleep'
    | 'cmdi.command'
    | 'cmdi.newline-command'
    | 'cmdi.obfuscation'
| 'cmdi.param-command'
    | 'cmdi.redirect'
    | 'cmdi.shell-path'
    | 'cmdi.shell-primitive'
    | 'cmdi.shellshock'
    | 'cmdi.subshell'
    | 'cmdi.windows-env'
    | 'code.java'
    | 'code.node-api'
    | 'code.node-critical'
    | 'code.php'
    | 'code.php-call'
    | 'code.python'
    | 'crlf.email-header'
    | 'crlf.header-injection'
    | 'crlf.in-path'
    | 'crlf.smuggling'
    | 'crlf.unicode-fold'
    | 'csrf.cross-site'
    | 'csrf.cross-site-referer'
    | 'csrf.opaque-origin'
    | 'csrf.opaque-referer'
    | 'csrf.token-invalid'
    | 'csrf.token-missing'
    | 'deser.dotnet'
    | 'deser.fastjson'
    | 'deser.java'
    | 'deser.node-serialize'
    | 'deser.php'
    | 'deser.python'
    | 'deser.react-flight'
    | 'deser.xml-decoder'
    | 'deser.yaml'
    | 'egress.host-not-allowed'
    | 'enc.null-byte'
    | 'enc.overlong-utf8'
    | 'field.array-index-too-large'
    | 'field.empty-name'
    | 'field.name-too-long'
    | 'field.nesting-too-deep'
    | 'graphql.ambiguous-operation'
    | 'graphql.batch-too-large'
    | 'graphql.fragment-cycle'
    | 'graphql.introspection'
    | 'graphql.persisted-only'
    | 'graphql.too-costly'
    | 'graphql.too-deep'
    | 'graphql.too-many-aliases'
    | 'graphql.too-many-directives'
    | 'graphql.too-many-fields'
    | 'graphql.too-many-tokens'
    | 'graphql.unbalanced'
    | 'graphql.variables-too-large'
    | 'guard.refused'
    | 'http2.reset-flood'
    | 'internal.error'
    | 'ip.banned'
    | 'ip.blocklisted'
    | 'jndi.lookup'
    | 'jndi.nested-lookup'
    | 'jndi.spring4shell'
    | 'jndi.text4shell'
    | 'jwt.alg-none'
    | 'jwt.embedded-key'
    | 'ldap.filter'
    | 'ldap.filter-nested'
    | 'leak.error-detail'
    | 'lfi.home-secret'
    | 'lfi.sensitive-file'
    | 'lfi.system-file'
    | 'lfi.system-path'
    | 'lfi.system-path-value'
    | 'lfi.wrapper'
    | 'limit.inspection-budget'
    | 'llm.authority-claim'
    | 'llm.bidi-controls'
    | 'llm.completion-trick'
    | 'llm.concealment'
    | 'llm.conversation-score'
    | 'llm.credential-request'
    | 'llm.delimiter-escape'
    | 'llm.document-instruction'
    | 'llm.encoded-instructions'
    | 'llm.encoded-payload'
    | 'llm.exfiltration'
    | 'llm.fictional-framing'
    | 'llm.hidden-characters-removed'
    | 'llm.hidden-content'
    | 'llm.homoglyph-mix'
    | 'llm.input-too-large'
    | 'llm.instruction-override'
    | 'llm.intent-model'
    | 'llm.invisible-tag-characters'
    | 'llm.memory-poisoning'
    | 'llm.new-instructions'
    | 'llm.obfuscated-instruction'
    | 'llm.obfuscation'
    | 'llm.output-active-content'
    | 'llm.output-image-exfiltration'
    | 'llm.output-link-exfiltration'
    | 'llm.output-markdown-smuggling'
    | 'llm.output-secret'
    | 'llm.output-system-prompt'
    | 'llm.output-too-large'
    | 'llm.output-tool-instruction'
    | 'llm.payload-splitting'
    | 'llm.prompt-extraction'
    | 'llm.rag-poisoning'
    | 'llm.repetition-flood'
    | 'llm.role-reassignment'
    | 'llm.role-tag'
    | 'llm.safety-disable'
    | 'llm.structured-role'
    | 'llm.template-placeholder'
    | 'llm.tool-abuse'
    | 'llm.translate-execute'
    | 'llm.zero-width-flood'
    | 'llm.zero-width-in-word'
    | 'multipart.ambiguous-filename'
    | 'multipart.bare-line-break'
    | 'multipart.blank-header-line'
    | 'multipart.boundary'
    | 'multipart.boundary-padding'
    | 'multipart.compressed'
    | 'multipart.content-type'
    | 'multipart.duplicate-disposition'
    | 'multipart.duplicate-parameter'
    | 'multipart.duplicate-part-type'
    | 'multipart.epilogue'
    | 'multipart.field-too-large'
    | 'multipart.header-too-large'
    | 'multipart.malformed-disposition'
    | 'multipart.malformed-filename'
    | 'multipart.malformed-header'
    | 'multipart.missing-disposition'
    | 'multipart.missing-name'
    | 'multipart.nested'
    | 'multipart.part-charset'
    | 'multipart.part-type'
    | 'multipart.preamble'
    | 'multipart.too-many-files'
    | 'multipart.too-many-part-headers'
    | 'multipart.too-many-parts'
    | 'multipart.transfer-encoding'
    | 'multipart.truncated'
    | 'multipart.unexpected-disposition-parameter'
    | 'multipart.unexpected-parameter'
    | 'multipart.unexpected-part-header'
    | 'nosql.bracket-operator'
    | 'nosql.js'
    | 'nosql.js-injection'
    | 'nosql.operator-injection'
    | 'nosql.operator-key'
    | 'nosql.operator-object'
    | 'nosql.operator-value'
    | 'nosql.pipeline-target'
    | 'nosql.regex-dos'
    | 'params.too-many'
    | 'path.absolute'
    | 'path.invalid'
    | 'path.null-byte'
    | 'path.reserved-name'
    | 'path.symlink-escape'
    | 'path.traversal'
    | 'probe.denied-flood'
    | 'probe.not-found-flood'
    | 'proto.constructor-prototype'
    | 'proto.key'
    | 'proto.path-value'
    | 'proto.prototype-path'
    | 'proto.runtime-pollution'
    | 'proto.view-engine-gadget'
    | 'proto.view-engine-key'
    | 'protocol.absolute-uri'
    | 'protocol.accept-encoding'
    | 'protocol.backslash-in-path'
    | 'protocol.body-on-bodyless-method'
    | 'protocol.charset'
    | 'protocol.content-encoding'
    | 'protocol.content-length'
    | 'protocol.content-type'
    | 'protocol.credentials-control-char'
    | 'protocol.duplicate-header'
    | 'protocol.forwarded-host'
    | 'protocol.forwarded-host-not-allowed'
    | 'protocol.header-too-long'
    | 'protocol.host-invalid'
    | 'protocol.host-missing'
    | 'protocol.host-not-allowed'
    | 'protocol.internal-header'
    | 'protocol.method'
    | 'protocol.method-override'
    | 'protocol.null-byte'
    | 'protocol.overlong-utf8'
    | 'protocol.path-depth'
    | 'protocol.path-traversal'
    | 'protocol.range'
    | 'protocol.rewrite-header'
    | 'protocol.smuggling-cl-te'
    | 'protocol.smuggling-expect'
    | 'protocol.smuggling-te'
    | 'protocol.too-many-cookies'
    | 'protocol.too-many-headers'
    | 'protocol.url-too-long'
    | 'rate.limit'
    | 'rate.route-limit'
    | 'redirect.embedded-credentials'
    | 'redirect.evasive-target'
    | 'redirect.external-target'
    | 'redirect.scheme'
    | 'rule.cumulative'
    | 'scanner.device-name'
    | 'scanner.dotfile'
    | 'scanner.path'
    | 'scanner.script-extension'
    | 'scanner.tool'
    | 'sqli.agg-func'
    | 'sqli.arith-tautology'
    | 'sqli.auth-bypass-op'
| 'sqli.blind-compare'
    | 'sqli.bool-func'
| 'sqli.cast-expr'
    | 'sqli.char-func'
| 'sqli.clause-inject'
| 'sqli.clause-tail'
    | 'sqli.comment-end'
    | 'sqli.conditional'
    | 'sqli.danger-func'
| 'sqli.dollar-quote'
    | 'sqli.empty-string-op'
    | 'sqli.empty-string-taut'
    | 'sqli.error-based'
    | 'sqli.func-probe'
    | 'sqli.hex-literal'
    | 'sqli.json-func'
    | 'sqli.mssql'
    | 'sqli.mysql-exec-comment'
| 'sqli.num-bool'
    | 'sqli.num-comment'
| 'sqli.num-comment-end'
    | 'sqli.num-compare'
    | 'sqli.oracle'
    | 'sqli.order-by-probe'
| 'sqli.pg-admin-func'
| 'sqli.pg-array-json'
    | 'sqli.pg-cast'
| 'sqli.pg-cast-literal'
| 'sqli.pg-catalog'
| 'sqli.pg-code'
| 'sqli.pg-copy'
| 'sqli.pg-decode'
| 'sqli.pg-dos'
| 'sqli.pg-env'
| 'sqli.pg-env-call'
| 'sqli.pg-env-word'
| 'sqli.pg-error-cast'
| 'sqli.pg-foreign'
| 'sqli.pg-privilege'
| 'sqli.pg-role-name'
| 'sqli.pg-session'
| 'sqli.pg-string-form'
| 'sqli.pg-untrusted-word'
    | 'sqli.postgres'
    | 'sqli.query'
    | 'sqli.quote-bool'
    | 'sqli.quote-bool-const'
    | 'sqli.quote-bool-const-end'
    | 'sqli.quote-bool-func'
    | 'sqli.quote-bool-ident'
    | 'sqli.quote-comment'
    | 'sqli.quote-comment-end'
| 'sqli.quote-concat'
    | 'sqli.quote-concat-func'
    | 'sqli.quote-having'
    | 'sqli.rare-func'
    | 'sqli.schema-probe'
    | 'sqli.select-from'
    | 'sqli.select-shape'
| 'sqli.set-clause'
    | 'sqli.sqlite'
    | 'sqli.stacked-ddl'
    | 'sqli.stacked-dml'
    | 'sqli.stacked-keyword'
| 'sqli.stacked-number'
| 'sqli.stacked-pg'
| 'sqli.stacked-quote'
    | 'sqli.stacked-select'
    | 'sqli.statement'
    | 'sqli.subquery'
| 'sqli.subquery-value'
    | 'sqli.tautology'
    | 'sqli.time-func'
| 'sqli.tool-probe'
    | 'sqli.union-select'
    | 'ssrf.cloud-metadata'
    | 'ssrf.credentials-internal'
    | 'ssrf.embedded-credentials'
    | 'ssrf.exotic-scheme'
    | 'ssrf.internal-host-exotic'
    | 'ssrf.internal-url'
    | 'ssrf.invalid-url'
    | 'ssrf.oast-domain'
    | 'ssrf.obfuscated-ip'
    | 'ssrf.private-address'
    | 'ssrf.scheme'
    | 'ssrf.too-many-redirects'
    | 'ssrf.url-confusion'
    | 'ssrf.wildcard-dns'
    | 'ssti.arithmetic'
    | 'ssti.erb-ejs'
    | 'ssti.erb-open'
    | 'ssti.freemarker-velocity'
    | 'ssti.handlebars'
    | 'ssti.java-el'
    | 'ssti.jinja'
    | 'ssti.ognl'
    | 'ssti.placeholder'
    | 'ssti.placeholder-call'
    | 'ssti.pug-code'
    | 'ssti.python-dunder'
    | 'ssti.razor'
    | 'ssti.smarty-php'
    | 'ssti.statement-tag'
    | 'tool.arguments-too-large'
    | 'tool.bad-arguments'
    | 'tool.bad-type'
    | 'tool.injected-argument'
    | 'tool.loop-limit'
    | 'tool.missing-argument'
    | 'tool.needs-confirmation'
    | 'tool.out-of-range'
    | 'tool.path-escape'
    | 'tool.pattern'
    | 'tool.repeat-limit'
    | 'tool.shell'
    | 'tool.ssrf'
    | 'tool.time-limit'
    | 'tool.too-long'
    | 'tool.too-many-arguments'
    | 'tool.unknown'
    | 'tool.unknown-argument'
    | 'trav.dotdot'
    | 'trav.dotdot-chain'
    | 'trav.dotdot-double'
    | 'trav.dotdot-only'
    | 'trav.unc-remote'
    | 'trav.windows'
    | 'upload.blocked-extension'
    | 'upload.filename-control-char'
    | 'upload.filename-path'
    | 'upload.filename-too-long'
    | 'ws.cross-site-origin'
    | 'ws.message-too-large'
    | 'ws.origin-missing'
    | 'ws.rate-limit'
    | 'ws.too-many-connections'
    | 'xpath.injection'
    | 'xss.attr-dangerous'
    | 'xss.attr-js-uri'
    | 'xss.char-code-string'
    | 'xss.css-expression'
    | 'xss.dangerous-tag'
    | 'xss.data-uri-b64'
    | 'xss.data-uri-b64-html'
    | 'xss.data-uri-html'
    | 'xss.data-uri-svg'
    | 'xss.event-handler-attr'
    | 'xss.event-handler-tag'
    | 'xss.html-comment'
    | 'xss.html-tag'
    | 'xss.js-breakout'
    | 'xss.js-probe'
    | 'xss.js-sink'
    | 'xss.js-uri'
    | 'xss.js-uri-obfuscated'
    | 'xss.scheme-escaped'
    | 'xss.script-tag'
    | 'xss.string-concat'
    | 'xss.template-expr'
    | 'xxe.entity';
  /** A verdict id, or the id of a rule added through `rules.extra`. */
  type ReasonId = VerdictId | (string & {});

  /** What ironwall does when it finds something: refuse it, only report it, or stay out of the way. */
  type Mode = 'block' | 'monitor' | 'off';
  /** How much evidence is needed before a request is refused. */
  type Sensitivity = 'balanced' | 'strict' | 'paranoid';
  /** Milliseconds, or a string such as "500ms", "10s", "5m", "1h", "7d". */
  type Duration = number | string;
  /** Bytes, or a string such as "100kb", "1mb". */
  type Bytes = number | string;
  /**
   * A string matches that path and everything below it ("/admin" matches "/admin/users"); a trailing "*"
   * makes it a plain prefix. Strings are compared without regard to case.
   */
  type PathPattern = string | RegExp | ((path: string, lowerCasedPath?: string) => boolean) | PathPattern[];
  type AnyServer = HttpServer | HttpsServer | Http2Server | Http2SecureServer;

  interface Limits {
    /** Longest request target (path and query). Default 4096. */
    url?: number;
    pathSegments?: number;
    /** Most header lines. Default 100. */
    headers?: number;
    headerValue?: number;
    cookies?: number;
    /** Most query or form parameters. Default 500. */
    params?: number;
    /** Largest body that is inspected as text (JSON, forms, XML). Default "1mb". */
    body?: Bytes;
    /** Largest upload (multipart or binary). Default "25mb". */
    upload?: Bytes;
    /** Largest single multipart text field. Default "256kb". */
    field?: Bytes;
    jsonDepth?: number;
    jsonKeys?: number;
    multipartParts?: number;
    files?: number;
    fieldNameLength?: number;
    fieldNesting?: number;
    arrayIndex?: number;
    rangeParts?: number;
    /** Time budget for inspecting one body, in milliseconds. Default 250. */
    inspectMs?: number;
    /** How long a held body may take to arrive. Default "30s". */
    bodyTimeout?: Duration;
  }

  interface Rule {
    /** "category.name", lower case. */
    id: string;
    /** Score from 1 (weak hint) to 5 (certain). */
    s: 1 | 2 | 3 | 4 | 5;
    /** Lowest sensitivity that loads the rule: 1 balanced, 2 strict, 3 paranoid. Default 1. */
    l?: 1 | 2 | 3;
    /** Lower-case literals; the rule's pattern only runs on values that contain at least one of them. */
    lits: string[];
    /** Second group of literals of which one must also be present. */
    and?: string[];
    /** Must not use the g or y flag, and must not backtrack super-linearly. */
    re: RegExp;
    /** Description shown in the rule list. */
    d?: string;
  }

  /** The multi-turn tracker: a conversation whose scores add up is refused even when no single message is. */
  interface LlmConversationOptions {
    /** Header that carries the conversation id. Default "x-conversation-id". */
    header?: string;
    /** Body field that carries it when the header is absent. Default "conversation_id"; null to only use the header. */
    field?: string | null;
    /** Total score at which the conversation is refused. Default 12. */
    threshold?: number;
    /** How fast an old score fades. Default "10m". */
    halfLife?: Duration;
    action?: 'block' | 'monitor';
    maxKeys?: number;
  }

  /** The guard over what the application sends back on a route that feeds a model. */
  interface LlmOutputOptions {
    /** "redact" (default) rewrites the answer, "block" refuses it, "monitor" only reports, "off" is the same as false. */
    mode?: 'monitor' | 'redact' | 'block' | 'off';
    /** Hosts whose images may be referenced by the answer. */
    allowedImageHosts?: string[];
    /** Largest answer that is inspected. Default "1mb". */
    maxBytes?: Bytes;
    /** Guard server-sent-event token streams as well. Default true. */
    stream?: boolean;
    /** The system prompt, so that an answer repeating it is caught. */
    systemPrompt?: string;
    /** Replace credentials in the answer. Default true. */
    redactSecrets?: boolean;
    /** Shortest opaque payload in a URL that counts as exfiltration. Default 32. */
    minExfilLength?: number;
  }

  interface LlmOptions {
    /** The routes whose values are model input. Nothing LLM-related runs until this, or a route's own `llm`, is set. */
    routes?: PathPattern | null;
    /** Score at which a request is refused. Default 6. */
    threshold?: number;
    action?: 'block' | 'monitor';
    /** Only these body fields are scanned; null (default) scans every string. */
    fields?: string[] | null;
    /** Scan the query string. Default true. */
    scanQuery?: boolean;
    /** Scan WebSocket messages. Default true. */
    scanWebsocket?: boolean;
    /** Scan header values. Default false. */
    scanHeaders?: boolean;
    /** Most strings taken from one request. Default 400. */
    maxStrings?: number;
    /** Most bytes scanned per request. Default "256kb". */
    maxScanBytes?: Bytes;
    /** Add the scores of every value in the request together. Default true. */
    aggregate?: boolean;
    /** Strip invisible characters from the body before the application sees it. Default true. */
    sanitize?: boolean;
    conversation?: false | true | LlmConversationOptions;
    /** Refuse a request whose estimated input tokens are above this. 0 (default) is off. */
    maxInputTokens?: number;
    output?: boolean | LlmOutputOptions;
  }

  interface RouteOptions {
    path: PathPattern;
    methods?: string[];
    /** Overrides the global mode for this route. "off" switches inspection, limits and CSRF checks off for it. */
    mode?: Mode;
    sensitivity?: Sensitivity;
    /** Same as mode: "off". */
    skip?: boolean;
    /** What a mistake on this route costs. Decides the risk thresholds that apply. Default `defaultTier`. */
    tier?: RouteTier;
    /**
     * Declares that the route is meant to answer without a credential. It does not change
     * enforcement; it answers the question the learning module would otherwise raise in
     * `ironwall decisions`.
     */
    public?: boolean;
    /** Who the route is for. A "people" route refuses a program that is not a named allowance. */
    audience?: 'people' | 'programs';
    /**
     * Lets unverified automation reach this route. Not available on a critical route: name the
     * client in `allow.bots` instead.
     */
    dangerouslyAllowUnverifiedAutomation?: boolean;
    /** `disable` takes rule ids or families; `modes` moves a rule or family to another state on this route only. */
    rules?: { disable?: string[]; modes?: Record<string, RuleState> };
    rateLimit?: false | { window?: Duration; max: number; by?: 'ip' | 'user' | 'key' };
    limits?: { body?: Bytes; upload?: Bytes };
    /** Body keys that this route never accepts (for example "role", "isAdmin"). */
    denyKeys?: string[];
    csrf?: boolean;
    /** Treat values of this route as input for a language model. Takes the same keys as the global `llm`. */
    llm?: boolean | LlmOptions;
    /** Allow HTML markup in values (rich-text editors). Script execution is still refused. */
    allowHtml?: boolean;
    graphql?: boolean | Partial<GraphqlOptions>;
  }

  interface GraphqlOptions {
    paths: PathPattern;
    maxDepth: number;
    maxAliases: number;
    maxFields: number;
    maxDirectives: number;
    maxBatch: number;
    /** "auto" (default) refuses introspection when NODE_ENV is "production". */
    introspection: 'auto' | boolean;
    /** Largest query cost, from the field count weighted by list sizes. Default 10000. */
    maxCost: number;
    /** Most lexical tokens in one document. Default 20000. */
    maxTokens: number;
    /** List size assumed when a field has no "first"/"last"/"limit" argument. Default 20. */
    defaultListSize: number;
    /** Largest "variables" object. Default "64kb". */
    maxVariableBytes: Bytes;
    maxVariableDepth: number;
    /** Only accept persisted queries (a document with an id, no query text). Default false. */
    persistedOnly: boolean;
  }

  interface CsrfTokenOptions {
    /** Cookie that carries the token. Default "ironwall.csrf". */
    cookie?: string;
    /** Header the token is echoed in. Default "x-csrf-token". */
    header?: string;
    /** Form field the token is echoed in. Default "_csrf". */
    field?: string;
    /** How long an issued token is good for. Default "12h". */
    ttl?: Duration;
    /** Signing secret, at least 16 characters. A random one is made per process when left out. */
    secret?: string;
  }

  interface CsrfOptions {
    /** "token" turns the double-submit token on and requires it. Default "auto". */
    mode?: 'auto' | 'strict' | 'token' | 'off';
    trustedOrigins?: string[];
    exclude?: PathPattern | null;
    sameSite?: 'allow' | 'deny';
    /** Fall back to the Referer header when there is no Origin. Default true. */
    referer?: boolean;
    /** The double-submit token. Default false; `mode: "token"` turns it on with these defaults. */
    token?: boolean | CsrfTokenOptions;
  }

  interface AiCrawlerOptions {
    /** "allow" (default) lets declared AI crawlers in, "limit" rate-limits them, "block" refuses them. */
    mode?: 'allow' | 'limit' | 'block';
    /** Window for "limit". Default "1m". */
    window?: Duration;
    /** Requests per crawler per window for "limit". Default 30. */
    max?: number;
    /** Crawler names that are always let through, compared without regard to case. */
    allow?: string[];
  }

  interface HeaderOptions {
    contentTypeOptions?: boolean;
    frameOptions?: string | false;
    referrerPolicy?: string | false;
    hsts?: string | false;
    crossOriginOpenerPolicy?: string | false;
    crossOriginResourcePolicy?: string | false | null;
    permittedCrossDomainPolicies?: string | false;
    originAgentCluster?: boolean;
    permissionsPolicy?: string | false | null;
    /** Content-Security-Policy for HTML responses that do not set their own. */
    csp?: string | false | ((req: IncomingMessage, res: ServerResponse) => string);
    /** Content-Security-Policy for every other response. */
    cspApi?: string | false | ((req: IncomingMessage, res: ServerResponse) => string);
    removePoweredBy?: boolean;
    corsSanity?: boolean;
  }

  interface BlockInfo {
    /** Incident reference shown to the client and written to the log. */
    id: string;
    status: number;
    /** Present only with response.exposeReason. */
    reason?: ReasonId;
  }

  interface Options {
    /** A starting point merged **under** your options: your value always wins, objects merge key by key. */
    preset?: Preset;
    /** Default "block". */
    mode?: Mode;
    /** Default "strict". */
    sensitivity?: Sensitivity;

    // ---- the layers a configuration is assembled from ----
    /**
     * An organisation policy layered under this project's options. Must agree with
     * `IRONWALL_POLICY` when both are set.
     */
    policyFile?: string | null;
    /** Settings a policy calls unsafe that this project keeps anyway, each until its date. */
    exceptions?: Array<{ path: string; reason: string; owner: string; expires: string | number | Date }>;
    /** Options per deployment, chosen by `project` or `IRONWALL_PROJECT`. */
    projects?: Record<string, Options>;
    /** Which entry of `projects` applies. */
    project?: string;
    /** The configuration format this was written against. 1 is anything written before it existed. */
    configVersion?: 1 | 2;
    /**
     * Names the deployment in reports, as a short lower-case name. Defaults to `NODE_ENV`, or
     * "development". "production" turns on the production guard even when `NODE_ENV` does not.
     */
    environment?: string;
    /**
     * The only way past the production guard, and for at most 24 hours: `until` may not be more
     * than a day ahead.
     */
    dangerouslyDisable?: { reason: string; owner: string; until: string | number | Date };
    /**
     * Keys challenge tokens, fingerprint salts and signed links; 32 characters or more. Random per
     * process by default, so set it when several instances have to agree. Falls back to
     * `IRONWALL_SECRET`.
     */
    secret?: string;

    // ---- how much risk a route tolerates, and who is asking ----
    /** Tier of a route that no `routes` entry names. Default "sensitive". */
    defaultTier?: RouteTier;
    /** Risk at which a client is checked and at which it is refused, per tier. */
    score?: { thresholds?: Partial<Record<RouteTier, { guard?: number; block?: number }>> };
    /**
     * Ask the application to check a client the firewall is unsure about (a passkey prompt, a
     * one-time code). Return true when the user has proved themselves, false when the
     * application has answered the request itself, undefined to let the firewall wait it out.
     */
    stepUp?: (req: IncomingMessage, res: ServerResponse, finding: { rule: string; detail: string; tier: RouteTier; risk: number }) => boolean | undefined;
    /** Who is signed in, so limits and budgets can be counted per account rather than per address. */
    identify?: (req: IncomingMessage) => { user?: string; tenant?: string; plan?: string; verified?: boolean; staff?: boolean; since?: number } | null;
    /** Treat strong signals as confirmed while an attack is under way. */
    underAttack?: boolean;
    /** Turn open decisions into hard requirements: for deployments that have closed them. */
    strict?: boolean;

    // ---- protection modules: `false` leaves one out entirely ----
    /** Never block real users: field treatment, known automation, framework conventions. */
    real?: boolean | Record<string, unknown>;
    /** Sign-in, session, token and sign-up protection. */
    auth?: boolean | Record<string, unknown>;
    /** Response headers, cookies, CORS, caching and the HTTP envelope. */
    web?: boolean | Record<string, unknown>;
    /** API shape, paging, batching and GraphQL limits. */
    api?: boolean | Record<string, unknown>;
    /** Campaign scoring, decoys, extraction limits and agent sessions. */
    agentguard?: boolean | Record<string, unknown>;
    /** Learn the application first, then enforce; persistence is optional and local. */
    learn?: boolean | Record<string, unknown>;
    /** Counters, the decision log, the incident timeline and the audit chain. */
    obs?: boolean | Record<string, unknown>;
    /** Coverage score and the per-route table. */
    reporting?: boolean | Record<string, unknown>;

    /**
     * The host names this application answers to: "example.com, www.example.com", or a list. The one
     * setting every check that has to know the site reads. It sets the Host allowlist (each name and
     * "www." of it; write "*.example.com" for every subdomain), the trusted origins for forms and
     * sockets, the hosts a redirect built from a request value may point at (openRedirect becomes
     * "strict"), and the origins a CORS answer may name.
     */
    domains?: string | string[];
    /**
     * Which peers are reverse proxies whose forwarding headers are believed. Default "auto": Cloudflare's
     * published ranges, whose CF-Connecting-IP is the client, and a peer on your own network (loopback, a
     * private range, a container network), which is a reverse proxy rather than a visitor; nobody else's
     * header is believed. false: nobody at all. true: any peer (only when the server cannot be reached
     * directly). "cloudflare", "loopback", "private", addresses or CIDR ranges: exactly those.
     */
    trustProxy?: boolean | 'auto' | string | string[];
    /**
     * Client addresses that are private or loopback are normally a proxy or an internal service. "exempt"
     * (default): they are not rate-limited, struck or banned. "limit": treat them like any client.
     */
    privateAddresses?: 'exempt' | 'limit';
    /** Header that carries the client address. Default "cf-connecting-ip" with trustProxy "cloudflare", otherwise "x-forwarded-for". */
    clientIpHeader?: string;
    /** Refuse requests that did not arrive through a trusted proxy. */
    requireProxy?: boolean;
    /** A secret header that only your proxy adds. Requests without it are refused. */
    originSecret?: { header: string; value: string };
    /** Host names this server answers for ("example.com", "*.example.com"). Replaces what `domains` derives. */
    allowedHosts?: string[];
    /**
     * Addresses and ranges that are never inspected, limited or banned. An entry bypasses every
     * check, so give it an owner and an end date; an entry past its end date stops being honoured.
     * A plain string is the version 1 form and never expires.
     */
    allowlist?: Array<string | { address?: string; cidr?: string; owner: string; expires: string | number | Date; reason?: string }>;
    /** Addresses and ranges that are always refused. */
    blocklist?: string[];

    limits?: Limits;
    methods?: string[];
    allowGetBody?: boolean;
    methodOverride?: 'strip' | 'allow' | 'block';
    /** x-original-url and friends: an IIS routing convention no Node application reads. Default "strip". */
    rewriteHeaders?: 'strip' | 'allow' | 'block';
    /** x-forwarded-host from a peer that is not a declared proxy. Default "strip". */
    forwardedHost?: 'strip' | 'allow' | 'block';
    charsets?: string[];
    contentEncodings?: string[];
    inspectHeaders?: boolean;
    emptyUserAgent?: 'allow' | 'block';
    jwt?: boolean;

    /**
     * `disable` takes rule ids or families (`'sqli'`, `'xss.html-tag'`); `modes` moves a rule or
     * family to `off`, `learn`, `guard` or `block`; `extra` adds rules of your own.
     */
    rules?: { disable?: string[]; modes?: Record<string, RuleState>; extra?: Rule[] };

    rateLimit?: false | { window?: Duration; max?: number };
    authLimit?: false | {
      paths?: PathPattern;
      window?: Duration;
      /** Failed sign-ins per address per window. Default 10. */
      max?: number;
      /** Sign-in attempts per address per window, failed or not. Default 60. */
      attempts?: number;
      /** Response statuses that count as a failed sign-in. Default [401, 403]. */
      failureStatuses?: number[];
      accountFields?: string[];
      /** Failed sign-ins per account per window, from any number of addresses. 0 turns it off. Default 20. */
      accountMax?: number;
    };
    probeLimit?: false | { window?: Duration; notFound?: number; denied?: number; strikes?: number };
    ban?: false | {
      /** Strike points at which a source is banned. Default 10. */
      strikeLimit?: number;
      halfLife?: Duration;
      /** Length of the first, second, third... ban. Default ["10m", "1h", "24h", "7d"]. */
      durations?: Duration[];
      /** Same switch as privateAddresses: "limit". Default false. */
      banPrivate?: boolean;
      maxTracked?: number;
    };
    scanner?: false | { paths?: boolean; userAgents?: boolean; extensions?: string[]; allowPaths?: PathPattern | null };
    /** What to do with declared AI crawlers. Default "allow". */
    aiCrawlers?: 'allow' | 'limit' | 'block' | AiCrawlerOptions;

    csrf?: false | CsrfOptions;
    headers?: false | HeaderOptions;
    cookies?: false | { secure?: boolean; sameSite?: 'Lax' | 'Strict' | 'None' | false; httpOnly?: boolean | 'session' };
    leakGuard?: boolean;
    cacheDeception?: boolean;
    openRedirect?: 'evasive' | 'strict' | 'off';
    allowedRedirectHosts?: string[];
    protoCanary?: boolean;

    graphql?: false | Partial<GraphqlOptions>;
    llm?: false | LlmOptions;
    uploads?: false | {
      blockExtensions?: string[];
      strictMultipart?: boolean;
      allowCompressed?: boolean;
      /** Judge the bytes of an uploaded file, not only its name and declared type. Default true. */
      scanContent?: boolean;
      /** How much of each file is read, from the start and from the end. Default '32kb'. */
      scanBytes?: Bytes;
      /** File parts of one request held for inspection at a time. Default 4. */
      maxScannedFiles?: number;
      /** Entries an archive may declare before it is refused. Default 2048. */
      maxArchiveEntries?: number;
      /** Uncompressed / compressed ratio above which an archive is a bomb. Default 200. */
      archiveBombRatio?: number;
    };
    websocket?: false | {
      origins?: string[] | null;
      requireOrigin?: boolean;
      maxMessageBytes?: Bytes;
      /** Messages per address per window. Default 120. */
      messages?: number;
      window?: Duration;
      maxConnectionsPerIp?: number;
      inspect?: boolean;
    };
    server?: false | {
      headersTimeout?: Duration | null;
      requestTimeout?: Duration | null;
      keepAliveTimeout?: Duration | null;
      maxRequestsPerSocket?: number | null;
      maxConnectionsPerIp?: number;
      http2ResetBudget?: number;
      http2ResetWindow?: Duration;
    };

    routes?: RouteOptions[];
    /** Paths that are not inspected at all (health checks, metrics). */
    skip?: PathPattern;

    response?: {
      status?: number;
      message?: string;
      json?: object | ((info: BlockInfo) => object) | null;
      html?: string | ((info: BlockInfo) => string) | null;
      /** Tell the client which rule fired. Leave off in production. */
      exposeReason?: boolean;
    };
    onBlock?: (event: BlockEvent, req: IncomingMessage | null) => void;
    /** false silences ironwall; a function receives every event. Default: one JSON line per event on stderr. */
    log?: false | ((event: BlockEvent | BanLogEvent | { action: 'warning'; message: string }) => void);
    /** Let requests through when ironwall itself fails. Default true. */
    failOpen?: boolean;
    /** Keep an uncaught IronwallError from ending the process. Default true. */
    rejectionHook?: boolean;
    /**
     * The runtime guards installed when the firewall is created: child_process, fs, and http/https/fetch.
     * Default true. Each entry takes the options of its protect* call, or false to leave that sink alone.
     * The database guard is not among them: it needs the client object (wall.protectDb(client)).
     */
    runtime?: boolean | {
      shell?: boolean | { mode?: 'block' | 'monitor'; allow?: string[] };
      fs?: boolean | { mode?: 'block' | 'monitor'; allow?: string[]; roots?: string[] | false };
      outbound?: boolean | {
        mode?: 'tainted' | 'all';
        allowHosts?: string[];
        egress?: { allow: string[]; mode?: 'block' | 'monitor' };
      };
    };
  }

  interface Match {
    rule: ReasonId;
    score: number;
    location: string;
    parameter: string;
    match: string;
  }

  interface BlockEvent {
    id: string;
    time: string;
    action: 'block' | 'monitor';
    reason: ReasonId;
    status: number;
    detail: string;
    ip: string;
    method: string;
    host: string;
    url: string;
    userAgent: string;
    score: number;
    matches: Match[];
  }

  interface BanEvent {
    /** The address, or the /64 network for IPv6. */
    key: string;
    until: string;
    untilMs: number;
    reason: ReasonId;
    offences: number;
  }

  interface BanLogEvent {
    action: 'ban';
    key: string;
    until: string;
    reason: ReasonId;
    offences: number;
  }

  interface Stats {
    requests: number;
    blocked: number;
    monitored: number;
    rateLimited: number;
    bannedHits: number;
    bans: number;
    faults: number;
    websocketMessages: number;
    trackedSources: number;
    activeBans: number;
    openSockets: number;
    rules: number;
    mode: Mode;
    sensitivity: Sensitivity;
  }

  interface CheckResult {
    score: number;
    blocked: boolean;
    matches: Array<{ rule: ReasonId; score: number; match: string }>;
  }

  interface Budget {
    consume(key: string, cost?: number): { allowed: boolean; count: number; remaining: number; resetMs: number };
    peek(key: string): number;
    reset(key: string): void;
  }

  // ---- language models -------------------------------------------------------------------------

  interface LlmFinding { id: VerdictId; weight: number; match: string }
  interface LlmOutputFinding { id: VerdictId; match: string; index: number }

  interface ScanInputOptions {
    /** Most bytes scanned. Default 262144. */
    maxBytes?: number;
    /** Decode base64, hex and ROT13 payloads and scan those too. Default true. */
    decode?: boolean;
    /** Undo spacing, homoglyphs, leetspeak and invisible characters and scan again. Default true. */
    obfuscation?: boolean;
    /** Also ask the learned model (lib/llm/model.json); the score is the stronger of the two opinions. Default true. */
    model?: boolean;
  }

  interface ScanInputResult {
    score: number;
    findings: LlmFinding[];
    /** Bytes that were scanned; absent for empty input. */
    bytes?: number;
    truncated?: boolean;
  }

  interface SanitizeInputOptions {
    control?: boolean;
    bidi?: boolean;
    zeroWidth?: boolean;
    tags?: boolean;
    joiners?: boolean;
  }

  interface FenceOptions {
    /** Where the content came from; shown in the fence header. */
    source?: string;
    /** Fence id; derived from the content when left out. */
    id?: string;
    label?: string;
    /** Extra line of guidance inside the header. */
    note?: string;
    maxBytes?: number;
  }

  interface ScanDocumentOptions {
    source?: string;
    /** Score at or above which the document is not safe. Default 6. */
    threshold?: number;
    /** Strip invisible characters. Default true. */
    sanitize?: boolean;
    /** Wrap the result in a fence. Default true. */
    fence?: boolean;
    maxBytes?: number;
  }

  interface ScanDocumentResult {
    score: number;
    findings: LlmFinding[];
    safe: boolean;
    /** The sanitised, fenced text to put in the context. */
    text: string;
    truncated: boolean;
  }

  type ContextDocument = string | { text: string; source?: string; label?: string };

  interface SafeContextOptions {
    threshold?: number;
    /** Drop documents that are not safe instead of fencing them. Default true. */
    drop?: boolean;
    maxBytes?: number;
    /** Largest context built. Default 1048576. */
    maxTotalBytes?: number;
  }

  interface SafeContextResult {
    text: string;
    used: number;
    blocked: Array<{ source: string; score: number; findings: LlmFinding[] }>;
    /** The worst score seen, dropped documents included. */
    score: number;
  }

  interface RedactResult { text: string; count: number; kinds: string[] }
  interface SecretFinding { kind: string; index: number; length: number }

  interface ScanOutputOptions {
    /** Hosts whose images the answer may reference. */
    allowedImageHosts?: string[];
    allowedLinkHosts?: string[];
    /** Shortest opaque payload in a URL that counts as exfiltration. Default 32. */
    minExfilLength?: number;
    /** The system prompt, so that an answer repeating it is caught. */
    systemPrompt?: string;
    maxBytes?: number;
    /** Inspect fenced code blocks too. Default false. */
    scanCode?: boolean;
    /** Look for instructions aimed at the tools of the agent reading the answer. Default true. */
    toolInstructions?: boolean;
    toolThreshold?: number;
    toolBytes?: number;
    decode?: boolean;
    obfuscation?: boolean;
  }

  interface ScanOutputResult {
    findings: LlmOutputFinding[];
    /** How many credentials were found. */
    secrets: number;
    score: number;
    truncated: boolean;
  }

  interface SanitizeOutputResult {
    text: string;
    changed: boolean;
    findings: LlmOutputFinding[];
    secrets: number;
    truncated: boolean;
  }

  interface StreamGuardOptions extends ScanOutputOptions {
    /** "monitor" (default) only reports, "redact" rewrites, "block" releases nothing from the first finding on. */
    mode?: 'monitor' | 'redact' | 'block';
    /** Characters held back so that a pattern split over two chunks is still seen. */
    lookbehind?: number;
    /** Rescan once this many new characters have arrived. */
    scanEvery?: number;
    /** The stream is server-sent events; data lines are guarded and the framing is kept. */
    sse?: boolean;
    onFinding?: (finding: LlmOutputFinding) => void;
    onBlocked?: (finding: LlmOutputFinding | undefined) => void;
  }

  interface StreamPush { out: string; findings: LlmOutputFinding[]; blocked: boolean }
  interface StreamPushObject { out: object[]; findings: LlmOutputFinding[]; blocked: boolean }
  interface StreamEnd { out: string | object[]; findings: LlmOutputFinding[]; blocked: boolean }

  class StreamGuard {
    constructor(opts?: StreamGuardOptions);
    /** Returns the text that is safe to release now. */
    push(chunk: string | Buffer | Uint8Array): StreamPush;
    /** Guard an SDK delta object by its text; the object is re-emitted, mutated in place when redacting. */
    pushObject(obj: object): StreamPushObject;
    /** Flush whatever is still held back. */
    end(): StreamEnd;
    readonly mode: 'monitor' | 'redact' | 'block';
    readonly findings: LlmOutputFinding[];
    readonly blocked: boolean;
  }

  interface Conversation { total: number; turns: number; blocked: boolean }

  class Conversations {
    constructor(opts?: { halfLife?: Duration; threshold?: number; maxKeys?: number; forget?: Duration });
    /** Add the score of one message to a conversation. */
    add(key: string, score: number, now?: number): Conversation;
    peek(key: string, now?: number): Conversation;
    reset(key: string): void;
    clear(): void;
    sweep(now?: number): void;
    readonly size: number;
  }

  // ---- tools -------------------------------------------------------------------------------------

  type ToolArgumentType = 'string' | 'number' | 'integer' | 'boolean' | 'object' | 'array' | 'null';

  interface ToolPathRule {
    /** Directory the value has to stay inside. */
    base: string;
    realpath?: boolean;
    /** The arguments this rule applies to; every string argument when left out. */
    args?: string[];
  }

  interface ToolUrlRule {
    allowHosts?: string | string[];
    allowPrivate?: boolean;
    schemes?: string[];
    args?: string[];
  }

  interface ToolArgumentSpec {
    type?: ToolArgumentType;
    required?: boolean;
    enum?: unknown[];
    maxLength?: number;
    minimum?: number;
    maximum?: number;
    maxItems?: number;
    pattern?: RegExp | string;
    patternMaxLength?: number;
    properties?: Record<string, ToolArgumentSpec>;
    items?: ToolArgumentSpec;
    /** Keep the value inside this directory. `base` alone is the short form. */
    paths?: ToolPathRule;
    base?: string;
    urls?: ToolUrlRule;
    /** The value may come from untrusted content. */
    trusted?: boolean;
  }

  interface ToolSpec {
    args?: Record<string, ToolArgumentSpec>;
    arguments?: Record<string, ToolArgumentSpec>;
    parameters?: Record<string, ToolArgumentSpec>;
    required?: string[];
    /** Accept arguments that were not declared. Declared arguments make a tool strict by default. */
    unknownArguments?: 'allow' | 'block';
    /** The call needs explicit human approval: pass { approved: true } to check(). */
    confirm?: boolean;
    /** The arguments end up in a shell; refuse metacharacters. */
    shell?: boolean | { quote?: 'none' | 'single' | 'double' };
    paths?: ToolPathRule;
    urls?: ToolUrlRule;
    maxArguments?: number;
    maxArgumentBytes?: number;
  }

  interface ToolFirewallSpec {
    tools?: Record<string, ToolSpec | true>;
    /** What to do with a tool that was not declared. Default "block". */
    unknown?: 'block' | 'allow';
    maxArgumentBytes?: number;
    /** Untrusted content for the whole firewall; an argument quoting it is refused. */
    untrusted?: string | string[];
  }

  interface ToolCall { name: string; arguments: Record<string, unknown> }
  interface ToolVerdict { allowed: boolean; id: VerdictId | null; detail: string; call: ToolCall }
  interface ToolBatchVerdict { allowed: boolean; id: VerdictId | null; detail: string; call: ToolCall | null }
  interface ToolCheckOptions {
    /** Approval for a tool declared `confirm: true`. */
    approved?: boolean;
    /** Untrusted content for this call only. */
    untrusted?: string | string[];
  }

  /** A model's tool call, in ironwall's shape or OpenAI's { function: { name, arguments } }. */
  type RawToolCall = unknown;

  interface ToolSession {
    step(call: RawToolCall, opts?: ToolCheckOptions): ToolVerdict;
    readonly steps: number;
    readonly elapsedMs: number;
    /** End the session; later steps are refused. */
    done(): { steps: number; elapsedMs: number; distinct: number };
  }

  interface ToolFirewall {
    /** Judge one tool call. */
    check(call: RawToolCall, opts?: ToolCheckOptions): ToolVerdict;
    /** Judge a batch; the first refusal wins. */
    checkMany(calls: RawToolCall[], opts?: ToolCheckOptions): ToolBatchVerdict;
    /** Wrap a handler so that it refuses arguments the firewall rejects. */
    wrap<A extends Record<string, unknown>, R, Rest extends unknown[]>(
      name: string,
      fn: (args: A, ...rest: Rest) => R,
      opts?: ToolCheckOptions | ((args: A) => ToolCheckOptions)
    ): (args: A, ...rest: Rest) => R;
    /** Check a call and run its handler. Throws when the call is refused. */
    run(call: RawToolCall, handlers: Record<string, (args: Record<string, unknown>, call: ToolCall) => unknown>, opts?: ToolCheckOptions): unknown;
    /** Budget for one agent loop: how many steps, how many identical steps and how long. */
    session(opts?: { maxSteps?: number; maxRepeats?: number; maxMs?: number; now?: () => number }): ToolSession;
    /** Add untrusted content (a retrieved document, a page, earlier tool output) for this turn. */
    taint(text: string): ToolFirewall;
    clearTaint(): ToolFirewall;
    readonly tools: string[];
  }

  // ---- cost ---------------------------------------------------------------------------------------

  type TokenInput = string | object | unknown[] | null | undefined;

  interface ModelPrice {
    /** USD per million input tokens. */
    input: number;
    /** USD per million output tokens. */
    output: number;
    /** USD per million input tokens served from the provider's cache. */
    cached: number;
  }

  interface CostResult {
    usd: number;
    input: number;
    output: number;
    model: string | null;
    /** false when the model name is not in the price table; the amounts are then 0. */
    known: boolean;
  }

  interface CostUsage {
    model?: string | number;
    inputTokens?: number;
    outputTokens?: number;
    cachedInputTokens?: number;
    promptTokens?: number;
    completionTokens?: number;
    cachedTokens?: number;
  }

  interface CostBudgetVerdict { allowed: boolean; used: number; remaining: number; resetMs: number }

  class CostBudget {
    constructor(opts: { limit: number; window?: Duration; windowMs?: Duration; by?: 'usd' | 'tokens'; maxKeys?: number });
    /** Charge `amount` to `key`. A charge that would cross the limit is refused and not counted. */
    consume(key: string, amount: number, now?: number): CostBudgetVerdict;
    peek(key: string, now?: number): CostBudgetVerdict;
    reset(key: string): void;
    sweep(now?: number): void;
    readonly by: 'usd' | 'tokens';
    readonly limit: number;
    readonly windowMs: number;
    readonly size: number;
  }

  interface GuardRequestInput {
    messages?: TokenInput;
    input?: TokenInput;
    model?: string;
    maxInputTokens?: number;
    maxOutputTokens?: number;
    outputTokens?: number;
    maxTokens?: number;
    images?: { cost?: number };
    perMessage?: number;
  }

  interface GuardRequestResult {
    ok: boolean;
    id: 'llm.input-too-large' | 'llm.output-too-large' | null;
    detail: string;
    inputTokens: number;
    outputTokens: number;
    model: string | null;
  }

  /** One prompt-injection signal, as loaded. */
  interface LlmSignal {
    id: VerdictId;
    /** Weight added to the score. */
    w: number;
    /** Weight used instead when the match sits in code or in a quoted string. */
    code?: number;
    lits: string[];
    re: RegExp;
    /** The script the signal needs, for the non-English signals. */
    script?: RegExp;
  }

  interface Llm {
    /** Score user text for prompt-injection signals. A score of 6 or more is the default threshold. */
    scanInput(text: string, opts?: ScanInputOptions): ScanInputResult;
    /** Remove characters a person cannot see but a model reads. */
    sanitizeInput(text: string, opts?: SanitizeInputOptions): string;
    /** Wrap untrusted content so that a model can tell it apart from its own instructions. */
    fence(text: string, opts?: FenceOptions): string;
    /** Inspect a retrieved document, web page, e-mail or tool result before it becomes context. */
    scanDocument(text: string, opts?: ScanDocumentOptions): ScanDocumentResult;
    /** Build one context block out of several documents, dropping the ones that are not safe. */
    safeContext(docs: ContextDocument | ContextDocument[], opts?: SafeContextOptions): SafeContextResult;
    /** Replace credentials (keys, tokens, private keys) with a placeholder. */
    redact(text: string): RedactResult;
    /** Locate credentials without rewriting the text. */
    findSecrets(text: string, limit?: number): SecretFinding[];
    /** Inspect model output before it reaches a browser, an agent or a tool. */
    scanOutput(text: string, opts?: ScanOutputOptions): ScanOutputResult;
    /** The enforcing form of scanOutput: redact, defang and strip. */
    sanitizeOutput(text: string, opts?: ScanOutputOptions): SanitizeOutputResult;
    /** The stream guard as a Transform, for pipeline(modelResponse, guardStream(), res). */
    guardStream(opts?: StreamGuardOptions): Transform;
    /** Wrap an SDK stream of strings, buffers or delta objects. */
    guardAsyncIterable<T>(iterable: AsyncIterable<T>, opts?: StreamGuardOptions): AsyncGenerator<string | T>;
    /** Wrap a fetch Response that carries a token stream. */
    guardResponse(response: Response, opts?: StreamGuardOptions): Response;
    /** Build a firewall for the tools a model may call. */
    toolFirewall(spec?: ToolFirewallSpec): ToolFirewall;
    /** Estimate the tokens in a string, a message or a list of messages. */
    estimateTokens(input: TokenInput, opts?: { images?: { cost?: number }; perMessage?: number }): number;
    /** What a call cost, from its token counts. */
    costOf(usage: CostUsage): CostResult;
    /** Find the price entry for a model name, accepting dated and provider-prefixed ids. */
    resolveModel(name: string | number): ({ model: string } & ModelPrice) | null;
    /** Check a request against per-request token caps before it is sent to the model. */
    guardRequest(req: GuardRequestInput): GuardRequestResult;
    readonly MODEL_PRICES: Readonly<Record<string, ModelPrice>>;
    /** The date the price table was checked, "YYYY-MM-DD". */
    readonly PRICES_AS_OF: string;
    readonly SIGNALS: readonly LlmSignal[];
    readonly SECRETS: ReadonlyArray<readonly [string, RegExp]>;
    /** The decodings (base64, hex, ROT13) that are scanned as well. */
    decodeCandidates(text: string): string[];
    readonly StreamGuard: typeof StreamGuard;
    readonly CostBudget: typeof CostBudget;
    readonly Conversations: typeof Conversations;
  }

  /** `wall.llm`: the module above, plus the helpers that are tied to one firewall. */
  interface WallLlm extends Llm {
    /** A counting budget shared with the firewall, by name. */
    budget(name: string, opts: { limit: number; window?: Duration; maxKeys?: number }): Budget;
    /** A money or token budget shared with the firewall, by name. */
    costBudget(name: string, opts: { limit: number; window?: Duration; by?: 'usd' | 'tokens'; maxKeys?: number }): CostBudget;
    /** The multi-turn tracker, or null when llm.conversation is off. */
    conversations(): Conversations | null;
    /** Shorthand for llm.toolFirewall(spec). */
    tools(spec?: ToolFirewallSpec): ToolFirewall;
  }

  interface DbOptions {
    dialect?: 'postgres' | 'mysql' | 'mariadb' | 'sqlite' | 'mssql' | 'standard';
    /** Method names that take SQL text as their first argument. */
    methods?: string[];
    /** How a refused query is reported when no callback was given: thrown, or as a rejected promise. */
    style?: 'sync' | 'async';
  }

  interface MongoOptions {
    /** "monitor" reports the finding and lets the query run. Default "block". */
    mode?: 'block' | 'monitor';
    /** Method names that take a query document. */
    methods?: string[];
  }

  interface QueryVerdict {
    ok: boolean;
    id: VerdictId | null;
    detail: string | null;
  }

  interface ShellOptions {
    /** "monitor" reports and lets the command run. Default "block". */
    mode?: 'block' | 'monitor';
    /** Commands that may be run at all, by base name. */
    allow?: string[];
  }

  interface FsOptions {
    /** "monitor" reports and lets the operation through. Default "block". */
    mode?: 'block' | 'monitor';
    /** Absolute directory prefixes the application may touch. */
    allow?: string[];
    /**
     * The folders the application works in. Access outside them is recorded as
     * `path.outside-app-root`. Defaults to the working directory, the main script's directory, the
     * temporary directory and the Node installation; `false` switches the check off.
     */
    roots?: string[] | false;
  }

  interface WebsocketAdapterOptions {
    origins?: string[] | null;
    requireOrigin?: boolean;
    maxMessageBytes?: Bytes;
    messages?: number;
    window?: Duration;
    maxConnectionsPerIp?: number;
    inspect?: boolean;
  }

  interface OutboundOptions {
    /** "tainted" (default): destinations named by the current request. "all": every outbound call made while handling a request. */
    mode?: 'tainted' | 'all';
    /** Hosts, "*.example.com" patterns, addresses or CIDR ranges that may be reached although they are not public. */
    allowHosts?: string[];
    /** Process-wide allowlist of hosts for outbound HTTP, including calls made by dependencies. */
    egress?: { allow: string[]; mode?: 'block' | 'monitor' };
  }

  interface SafeFetchInit {
    method?: string;
    headers?: Record<string, string> | Headers;
    body?: string | Buffer | Uint8Array | null;
    signal?: AbortSignal;
    redirect?: 'follow' | 'manual' | 'error';
  }

  interface SafeFetchOptions {
    allowHosts?: string[];
    allowPrivate?: boolean;
    /** Default 5. */
    maxRedirects?: number;
    /** Milliseconds for the whole exchange. Default 10000. */
    timeout?: number;
    /** Largest response body. Default 10 MiB. */
    maxBytes?: number;
    schemes?: string[];
  }

  interface UrlVerdict { ok: boolean; reason?: ReasonId; host?: string; url?: URL }

  interface RequestInfo {
    /** The client address after proxy headers were resolved. */
    ip: string;
    viaProxy: boolean;
    secure: boolean;
    host: string;
    score: number;
    mode: Mode;
    incident: string | null;
  }

  interface CsrfViolation {
    id: 'csrf.token-missing' | 'csrf.token-invalid';
    status: number;
    strikes: number;
    detail: string;
  }

  interface TlsInfo {
    protocol: string | null;
    cipher: string | null;
    /** Key-exchange group. Node.js reports it for client sockets only, from version 24; null everywhere else, including on a server. */
    group: string | null;
    postQuantum: boolean | null;
  }

  interface PqStatus {
    node: string;
    openssl: string;
    /** TLS can negotiate X25519MLKEM768. */
    hybridKeyExchange: boolean;
    keyExchangeGroups: readonly string[];
    mlKem: boolean;
    mlDsa: boolean;
    slhDsa: boolean;
    encapsulate: boolean;
  }

  type IronwallTlsOptions = TlsOptions & {
    /** "prefer" (default): hybrid post-quantum groups first, classical as fallback. "require": hybrid only. "off": leave the groups alone. */
    pq?: 'prefer' | 'require' | 'off';
  };

  interface Ironwall {
    /** Express / Connect middleware. */
    (req: IncomingMessage, res: ServerResponse, next: (err?: unknown) => void): void;

    // ---- integrations ----
    middleware(): Ironwall;
    express(): Ironwall;
    /** Protect a Node server directly: every request, protocol upgrades, connection limits, timeouts. Works under any framework. */
    attach<T extends AnyServer>(server: T): T;
    /** Wrap a plain request listener. */
    wrap(listener: RequestListener): RequestListener;
    /** Fastify plugin: fastify.register(wall.fastify). */
    readonly fastify: (instance: any, options: any, done: (err?: Error) => void) => void;
    /** Koa middleware. */
    koa(): (ctx: any, next: () => Promise<unknown>) => Promise<void>;
    /** Wrap a handler that takes a web-standard Request and returns a Response. */
    fetchHandler<A extends unknown[]>(handler: (request: Request, ...rest: A) => Response | Promise<Response>, opts?: { clientIp?: (request: Request, ...rest: A) => string }): (request: Request, ...rest: A) => Promise<Response>;
    /** Protect a WebSocketServer from the "ws" package: handshake, messages, connection limits. */
    ws<T>(wss: T, opts?: WebsocketAdapterOptions): T;
    /** Protect a Socket.IO server. */
    socketio<T>(io: T, opts?: WebsocketAdapterOptions): T;

    // ---- runtime guards ----
    /** Guard a database client or pool: a query is refused when request input changes its structure. Without arguments, looks for installed drivers. */
    protectDb<T>(client: T, opts?: DbOptions): T;
    protectDb(): string[];
    /** Check one query by hand. Throws IronwallError when it must not run. */
    checkSql(sql: string, opts?: { dialect?: DbOptions['dialect']; params?: unknown[] | Record<string, unknown> }): true;
    /** Guard a MongoDB client, database, collection or Mongoose model. Without arguments, looks for installed drivers. */
    protectMongo<T>(client: T, opts?: MongoOptions): T;
    protectMongo(): string[];
    /** Judge a query document by hand; never throws and reports nothing. */
    checkQuery(doc: unknown, opts?: { inputs?: string[] }): QueryVerdict;
    /** Guard child_process against command injection. */
    protectShell(opts?: ShellOptions): typeof import('child_process');
    /** Guard fs against path traversal. */
    protectFs(opts?: FsOptions): typeof import('fs');
    /** Resolve an untrusted relative path inside a base directory, or throw. */
    safePath(base: string, userPath: string, opts?: { realpath?: boolean }): string;
    /** Guard outbound HTTP (http, https, fetch) against server-side request forgery. */
    protectOutbound(opts?: OutboundOptions): unknown;
    /** Fetch a URL that came from a user: public destinations only, redirects re-checked, connection pinned to the checked address. */
    fetch(url: string | URL, init?: SafeFetchInit, opts?: SafeFetchOptions): Promise<Response>;
    /** Judge a URL without resolving it. */
    checkUrl(url: string | URL, opts?: { allowHosts?: string[]; allowPrivate?: boolean; schemes?: string[] }): UrlVerdict;
    /** Run a function without the runtime guards, for code that builds dynamic queries or commands on purpose. */
    unguarded<T>(fn: () => T): T;
    /** Run a function with `req` as the current request (promise-based frameworks). */
    runInContext<T>(req: IncomingMessage, fn: () => T): T;

    // ---- inspection outside HTTP ----
    check(value: string, location?: 'path' | 'query' | 'header' | 'cookie' | 'body' | 'name' | 'filename' | 'websocket'): CheckResult;
    checkData(data: unknown): { blocked: boolean; reason: ReasonId | null; score: number; matches: Match[] };
    llm: WallLlm;

    // ---- protection modules ----
    /** What the firewall found out at startup: a finding per protection, and the open decisions. */
    report(): StartupReport;
    /** Which state each rule is in, and how to move one. */
    policy: PolicyApi;
    /** Escaping, safe merging and running a program without a shell. */
    readonly safe: Safe;
    /** Never block real users: field treatment, known automation, the false-positive report. */
    real: Record<string, any>;
    /** Sign-in, session and sign-up protection. */
    auth: Record<string, any>;
    /** Response headers, cookies, CORS, caching and the HTTP envelope. */
    web: { nonce(res: ServerResponse): string; findings(): Record<string, number> } & Record<string, any>;
    /** API shape, paging, batching and GraphQL limits. */
    api: Record<string, any>;
    /** Campaign scoring, decoys, extraction limits and agent sessions. */
    agentguard: Record<string, any>;
    /** What the firewall has learned about this application, and what it proposes. */
    learn: Record<string, any>;
    /** Counters, the decision log and the incident timeline. */
    obs: Record<string, any>;
    /** Coverage score, per-route table and the catalogue of protections. */
    reporting: Record<string, any>;

    // ---- control ----
    on(event: 'block' | 'monitor' | 'guard', listener: (event: BlockEvent) => void): Ironwall;
    on(event: 'ban', listener: (event: BanEvent) => void): Ironwall;
    on(event: 'unban', listener: (event: { key: string }) => void): Ironwall;
    on(event: 'warning', listener: (event: { key: string; message: string }) => void): Ironwall;
    on(event: 'fault', listener: (event: { where: string; error: unknown }) => void): Ironwall;
    on(event: 'startup', listener: (report: StartupReport) => void): Ironwall;
    on(event: 'promote' | 'demote' | 'learn' | 'hold', listener: (event: Record<string, unknown>) => void): Ironwall;
    off(event: string, listener: (...args: any[]) => void): Ironwall;
    /** Ban an address. Returns the time the ban ends (ms since epoch). */
    ban(ip: string, duration?: Duration, reason?: string): number;
    unban(ip: string): boolean;
    isBanned(ip: string): boolean;
    bans(): Array<{ key: string; until: number; reason: ReasonId; offences: number }>;
    /** Add strike points for a request or address from application code. */
    strike(target: string | IncomingMessage, points?: number, reason?: string): void;
    /** Report a failed sign-in for applications that do not answer with 401 or 403. */
    recordAuthFailure(req: IncomingMessage, account?: string): void;
    /** Issue a double-submit CSRF token, set its cookie on `res`, and return the token for the form or header. */
    csrfToken(req: IncomingMessage, res?: ServerResponse | null): string;
    /** Verify a double-submit token by hand. null means the request is good. */
    verifyCsrf(req: IncomingMessage, body?: Record<string, unknown> | null): CsrfViolation | null;
    budget(name: string, opts: { limit: number; window?: Duration; maxKeys?: number }): Budget;
    /** A budget measured in money or in tokens, for example model spend per user per day. */
    costBudget(name: string, opts: { limit: number; window?: Duration; by?: 'usd' | 'tokens'; maxKeys?: number }): CostBudget;
    stats(): Stats;
    rules(): RuleInfo[];
    info(req: IncomingMessage): RequestInfo | null;
    /** Stop background timers. */
    close(): void;

    // ---- TLS ----
    tls(opts?: IronwallTlsOptions): TlsOptions;
    tlsInfo(reqOrSocket: IncomingMessage | TLSSocket | Duplex): TlsInfo | null;
    pqStatus(): PqStatus;

    /** The underlying engine, for advanced use. */
    readonly guard: Guard;
  }

  /** The state a rule is in: what a finding of that rule is allowed to do. */
  type RuleState = 'off' | 'learn' | 'guard' | 'block';

  type Preset = 'standard' | 'api' | 'strict' | 'fintech' | 'trading';

  /**
   * A rule as `wall.rules()` reports it. This is not `Rule`, which is the shape you write a rule
   * of your own in and pass to `rules.extra`.
   */
  interface RuleInfo {
    id: ReasonId;
    category: string;
    /** Score from 1 (weak hint) to 5 (certain). */
    score: number;
    description: string;
  }

  /** How much risk a route tolerates before a client is checked or refused. */
  type RouteTier = 'public' | 'authenticated' | 'sensitive' | 'critical';

  interface PolicyApi {
    /** The state a rule is in right now. */
    state(rule: string): RuleState;
    /** Move a rule at run time. Configuration still wins. Returns true when the state changed. */
    move(rule: string, state: RuleState, reason?: string): boolean;
    /** Undo a move. */
    restore(rule: string): boolean;
    /** Every rule a protection declared, with its title, certainty and state. */
    rules(): Array<{ id: string; title: string; spec: string[]; module: string; certainty: 'confirmed' | 'strong' | 'app'; category: string; state: RuleState }>;
    /** Until `until`, every rule only reports. 0 ends it. */
    monitorOnly(until: Date | number): void;
  }

  interface StartupReport {
    findings: Array<{ module: string; level: 'ok' | 'info' | 'warn' | 'fail'; check: string; detail: string }>;
    decisions: Array<{ id: string; module: string; question: string; suggestion: string; evidence: string }>;
    toJSON(): { findings: StartupReport['findings']; decisions: StartupReport['decisions'] };
  }

  interface Safe {
    /** Quote one shell argument. Throws on a null byte. */
    shellArg(value: string | number | boolean, platform?: NodeJS.Platform): string;
    /** Make a value usable as one path segment: separators and device names cannot survive. */
    pathSegment(value: string | number | boolean, opts?: { replacement?: string; maxLength?: number }): string;
    /** Quote a table or column name, after checking it is one. Pass `allow` for names from a request. */
    sqlIdentifier(name: string, opts?: { dialect?: string; allow?: string[] | Set<string> }): string;
    htmlAttr(value: string | number | boolean): string;
    ldapFilter(value: string | number | boolean): string;
    ldapDn(value: string | number | boolean): string;
    /** A complete XPath string literal, quotes included. */
    xpath(value: string | number | boolean): string;
    csvCell(value: string | number | boolean, opts?: { quote?: boolean }): string;
    luceneQuery(value: string | number | boolean): string;
    /** Deep merge that never reaches the prototype chain. */
    safeMerge<T extends object>(target: T, ...sources: object[]): T;
    safeAssign<T extends object>(target: T, ...sources: object[]): T;
    safeSet<T extends object>(target: T, path: string | string[], value: unknown): T;
    /** JSON.parse without the keys that reach the prototype. */
    safeJson<T = unknown>(text: string, opts?: { maxDepth?: number }): T;
    isUnsafeKey(key: unknown): boolean;
    /** Start a program with no shell anywhere. */
    run(file: string, args?: Array<string | number | boolean>, opts?: Record<string, unknown>): Promise<{ stdout: string | Buffer; stderr: string | Buffer }>;
    runSync(file: string, args?: Array<string | number | boolean>, opts?: Record<string, unknown>): { stdout: string | Buffer; stderr: string | Buffer; status: number | null };
  }

  class Guard {
    constructor(options?: Options);
    handle(req: IncomingMessage, res: ServerResponse, next: () => void): void;
    upgrade(req: IncomingMessage, socket: Duplex, proceed: () => void): void;
    check(value: string, location?: string): CheckResult;
    stats(): Stats;
    close(): void;
    on(event: string, listener: (...args: any[]) => void): this;
  }

  class Engine {
    constructor(opts?: { level?: 1 | 2 | 3; disable?: string[]; extraRules?: Rule[] });
    describe(): Array<{ id: ReasonId; category: string; score: number; description: string }>;
  }

  /** Thrown into application code by a runtime guard that stopped an operation. */
  class IronwallError extends Error {
    constructor(reason?: ReasonId, message?: string);
    code: 'IRONWALL_BLOCKED';
    reason: ReasonId;
    status: 403;
    statusCode: 403;
    expose: false;
  }

  /** A set of addresses and CIDR ranges, matched without allocating. */
  class CidrSet {
    constructor(list?: string[]);
    add(spec: string): CidrSet;
    has(ip: string | ParsedIp | null): boolean;
    hasParsed(ip: ParsedIp | null): boolean;
    readonly size: number;
  }

  interface ParsedIp { v: 4 | 6; s: string }

  type IpClass = 'public' | 'private' | 'loopback' | 'linklocal' | 'cgnat' | 'metadata' | 'multicast'
    | 'unspecified' | 'reserved' | 'documentation' | 'benchmark' | 'invalid';

  const llm: Llm;
  /** Escaping, safe merging and running a program without a shell. */
  const safe: Safe;
  const ip: {
    parse(address: string): ParsedIp | null;
    classify(address: string | ParsedIp | null): IpClass;
    CidrSet: typeof CidrSet;
    CLOUDFLARE_RANGES: string[];
  };
  /** The symbol under which an inspected request carries its ironwall context. */
  const CTX: unique symbol;
  function checkQuery(doc: unknown, opts?: { inputs?: string[] }): QueryVerdict;
  function safePath(base: string, userPath: string, opts?: { realpath?: boolean }): string;
  function checkUrl(url: string | URL, opts?: { allowHosts?: string[]; allowPrivate?: boolean; schemes?: string[] }): UrlVerdict;
  function tls(opts?: IronwallTlsOptions): TlsOptions;
  function tlsInfo(socket: TLSSocket | Duplex): TlsInfo | null;
  function pqStatus(): PqStatus;
  const version: string;
}

/** Create a firewall. The result is an Express/Connect middleware that also carries every other integration as a method. */
declare function ironwall(options?: ironwall.Options): ironwall.Ironwall;

export = ironwall;
