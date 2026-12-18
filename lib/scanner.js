'use strict';

/**
 * Recognition of mass scanners: paths that no user of a Node.js application ever
 * requests, and the User-Agent strings of attack tools. A hit here is strong
 * evidence of hostile intent, so the source earns heavy strikes.
 */

// Tested against the decoded, lower-cased request path.
const TRAP_DOTFILE = /(?:^|\/)\.(?:env(?:[.\-_][\w.-]{1,24})?|git(?:\/|$|config$|ignore$|-credentials$)|gitlab-ci\.yml|svn(?:\/|$)|hg(?:\/|$)|bzr(?:\/|$)|aws(?:\/|$)|ssh(?:\/|$)|kube(?:\/|$)|docker(?:\/|$)|dockerenv|npmrc|yarnrc|netrc|pgpass|htpasswd|htaccess|ds_store|vscode(?:\/|$)|idea(?:\/|$)|bash_history|zsh_history|terraform(?:\/|$)|travis\.yml|circleci(?:\/|$)|config(?:\/|$)|my\.cnf|s3cfg|boto|ftpconfig|remote-sync\.json|composer(?:\/|$)|cache(?:\/|$)|local(?:\/|$))(?:$|[\/?;])?/;

const TRAP_PATH = new RegExp('(?:^|/)(?:' + [
  'wp-(?:admin|login\\.php|content|includes|config|json|cron\\.php|signup\\.php|trackback\\.php|comments-post\\.php|links-opml\\.php|mail\\.php)',
  'xmlrpc\\.php', 'wlwmanifest\\.xml', 'phpmyadmin', 'pma', 'myadmin', 'mysqladmin', 'adminer', 'phpinfo', 'phpunit', 'eval-stdin\\.php',
  'cgi-bin', 'server-status', 'server-info', 'jmx-console', 'web-console', 'invoker',
  'manager/(?:html|text|status|jmxproxy)', 'host-manager', 'solr/admin',
  'actuator/(?:env|heapdump|gateway|jolokia|logfile|mappings|beans|configprops|threaddump|trace|shutdown|restart|refresh)',
  'jolokia', '_ignition', 'telescope/requests', '_profiler', '_debugbar', 'debug/default/view', 'debug/pprof',
  'elmah\\.axd', 'trace\\.axd', 'web-inf', 'meta-inf', '_vti_(?:bin|pvt|cnf|inf)',
  'owa/auth', 'ecp', 'autodiscover/autodiscover\\.xml', 'remote/(?:login|fgt_lang|logincheck)', 'dana-na', 'dana-cached', '\\+csco[et]\\+',
  'boaform', 'hnap1', 'gponform', 'goform', 'setup\\.cgi', 'nmaplowercheck\\d*', 'nice ports,',
  'vendor/(?:phpunit|composer/installed)', 'composer\\.(?:json|lock)', 'package-lock\\.json', 'yarn\\.lock', 'pnpm-lock\\.yaml',
  'dockerfile', 'docker-compose\\.ya?ml', 'id_(?:rsa|dsa|ecdsa|ed25519)', 'terraform\\.tfstate',
  '(?:dump|backup|db|database|data|site|www|web|wwwroot|htdocs|public_html|app|old|new|temp|test)\\.(?:sql|sql\\.gz|zip|tar|tar\\.gz|tgz|rar|7z|bak)',
  '[\\w.-]{1,80}\\.(?:bak|old|orig|save|swp|swo|sqlite3?|mdb|tfstate|p12|pfx|jks)',
  'wp-config[\\w.-]{0,20}', 'configuration\\.php', 'localsettings\\.php', 'web\\.config', 'sftp-config\\.json',
  'aws/credentials', 'credentials\\.(?:json|xml|csv)', 'secrets?\\.(?:json|ya?ml|env)'
].join('|') + ')(?:$|[/?;])');

const WINDOWS_DEVICE = /(?:^|\/)(?:con|aux|nul|prn|com[1-9]|lpt[1-9])(?:$|[\/.])/;

const DEFAULT_SCRIPT_EXTENSIONS = ['php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'phar', 'asp', 'aspx', 'ashx', 'asmx', 'axd', 'jsp', 'jspx', 'jspa', 'do', 'action', 'cgi', 'cfm', 'nsf'];

function compileExtensions(list) {
  if (!list || list.length === 0) return null;
  const safe = list.map((e) => String(e).toLowerCase().replace(/^\./, '').replace(/[^a-z0-9]/g, '')).filter(Boolean);
  return new RegExp('\\.(?:' + safe.join('|') + ')(?:$|[/?;])');
}

const ATTACK_TOOLS = /\b(?:sqlmap|nikto|nmap|masscan|zgrab|zmap|nuclei|wpscan|acunetix|netsparker|invicti|nessus|openvas|qualys|w3af|arachni|skipfish|dirbuster|dirb|gobuster|ffuf|feroxbuster|wfuzz|hydra|medusa|havij|sqlninja|jsql|commix|xsser|xsstrike|dalfox|whatweb|wafw00f|joomscan|droopescan|cmsmap|fimap|metasploit|burpcollaborator|burpsuite|zaproxy|owasp zap|appscan|webinspect|golismero|morfeus|jorgee|zmeu|muieblackcat|react2shellscanner|interactsh|hakrawler|gospider|jaeles|paramspider|kiterunner|l9explore|l9tcpid|censysinspect|expanse|internetmeasurement|binaryedge|projectdiscovery|fuzz faster u fool|scrapy|sqlmap\/|go-http-client\/1\.1 \(scanner\))\b/i;

// Crawlers that fetch for a model or an assistant and name themselves. Scraping frameworks
// (Scrapy, python-requests and the like) are tools, not crawlers: they are matched above.
const AI_CRAWLERS = /\b(?:gptbot|chatgpt-user|oai-searchbot|claudebot|claude-web|claude-user|claude-searchbot|anthropic-ai|ccbot|bytespider|tiktokspider|perplexitybot|perplexity-user|amazonbot|amzn-searchbot|amzn-user|applebot-extended|google-extended|googleother(?:-image|-video)?|googleagent-mariner|gemini-deep-research|meta-externalagent|meta-externalfetcher|facebookbot|cohere-ai|cohere-training-data-crawler|diffbot|imagesiftbot|omgili(?:bot)?|youbot|ai2bot|timpibot|duckassistbot|mistralai-user|petalbot|kangaroo bot|webzio-extended|icc-crawler|firecrawlagent|brightbot|semrushbot-ocob|novaact)\b/i;

// Matched token -> the name its operator publishes, so a policy can be keyed on one spelling.
const AI_CRAWLER_NAMES = new Map([
  ['gptbot', 'GPTBot'], ['chatgpt-user', 'ChatGPT-User'], ['oai-searchbot', 'OAI-SearchBot'],
  ['claudebot', 'ClaudeBot'], ['claude-web', 'Claude-Web'], ['claude-user', 'Claude-User'], ['claude-searchbot', 'Claude-SearchBot'], ['anthropic-ai', 'anthropic-ai'],
  ['google-extended', 'Google-Extended'], ['googleother', 'GoogleOther'], ['googleother-image', 'GoogleOther-Image'], ['googleother-video', 'GoogleOther-Video'],
  ['googleagent-mariner', 'GoogleAgent-Mariner'], ['gemini-deep-research', 'Gemini-Deep-Research'],
  ['perplexitybot', 'PerplexityBot'], ['perplexity-user', 'Perplexity-User'],
  ['meta-externalagent', 'meta-externalagent'], ['meta-externalfetcher', 'meta-externalfetcher'], ['facebookbot', 'FacebookBot'],
  ['bytespider', 'Bytespider'], ['tiktokspider', 'TikTokSpider'],
  ['amazonbot', 'Amazonbot'], ['amzn-searchbot', 'Amzn-SearchBot'], ['amzn-user', 'Amzn-User'],
  ['applebot-extended', 'Applebot-Extended'], ['ccbot', 'CCBot'],
  ['cohere-ai', 'cohere-ai'], ['cohere-training-data-crawler', 'cohere-training-data-crawler'],
  ['duckassistbot', 'DuckAssistBot'], ['mistralai-user', 'MistralAI-User'], ['diffbot', 'Diffbot'], ['imagesiftbot', 'ImagesiftBot'],
  ['omgili', 'Omgili'], ['omgilibot', 'Omgilibot'], ['youbot', 'YouBot'], ['ai2bot', 'AI2Bot'], ['timpibot', 'Timpibot'],
  ['petalbot', 'PetalBot'], ['kangaroo bot', 'Kangaroo Bot'], ['webzio-extended', 'Webzio-Extended'], ['icc-crawler', 'ICC-Crawler'],
  ['firecrawlagent', 'FirecrawlAgent'], ['brightbot', 'Brightbot'], ['semrushbot-ocob', 'SemrushBot-OCOB'], ['novaact', 'NovaAct']
]);

// Agent stacks that announce the framework instead of a crawler name. A bare HTTP client
// (node-fetch, undici, axios) is not enough: one of these markers has to be in the string.
const AI_AGENTS = /\b(?:langchainjs|langchain|langgraph|langsmith|llama[-_]?index|llamaindex|autogpt|babyagi|agentgpt|crewai|autogen|semantic[-_]kernel|haystack|dspy|smolagents|browser[-_]use|stagehand|agentql|openai-python|openai-node|openai-ruby|openai-go|openai-java|anthropic-sdk|anthropic-python|anthropic-ai|anthropic-typescript|mistral-client|cohere-python|litellm|ollama|llamafile|vercel-ai|instructor|guidance|modelcontextprotocol|mcp-client|claude-code|codex-cli|opencode|aider|cline|roo-code|continuedev|gptscript|flowise|dify|n8n-ai)\b/i;

const AI_AGENT_NAMES = new Map([
  ['langchain', 'LangChain'], ['langchainjs', 'LangChain'], ['langgraph', 'LangGraph'], ['langsmith', 'LangSmith'],
  ['llama-index', 'LlamaIndex'], ['llama_index', 'LlamaIndex'], ['llamaindex', 'LlamaIndex'],
  ['autogpt', 'AutoGPT'], ['babyagi', 'BabyAGI'], ['agentgpt', 'AgentGPT'], ['crewai', 'CrewAI'], ['autogen', 'AutoGen'],
  ['semantic-kernel', 'Semantic Kernel'], ['semantic_kernel', 'Semantic Kernel'], ['haystack', 'Haystack'], ['dspy', 'DSPy'],
  ['smolagents', 'smolagents'], ['browser-use', 'browser-use'], ['browser_use', 'browser-use'], ['stagehand', 'Stagehand'], ['agentql', 'AgentQL'],
  ['openai-python', 'openai-python'], ['openai-node', 'openai-node'], ['openai-ruby', 'openai-ruby'], ['openai-go', 'openai-go'], ['openai-java', 'openai-java'],
  ['anthropic-sdk', 'anthropic-sdk'], ['anthropic-python', 'anthropic-python'], ['anthropic-typescript', 'anthropic-typescript'], ['anthropic-ai', 'anthropic-sdk'],
  ['mistral-client', 'mistral-client'], ['cohere-python', 'cohere-python'], ['litellm', 'LiteLLM'], ['ollama', 'Ollama'], ['llamafile', 'llamafile'],
  ['vercel-ai', 'Vercel AI SDK'], ['instructor', 'Instructor'], ['guidance', 'guidance'],
  ['modelcontextprotocol', 'MCP client'], ['mcp-client', 'MCP client'], ['claude-code', 'Claude Code'], ['codex-cli', 'Codex CLI'],
  ['opencode', 'opencode'], ['aider', 'Aider'], ['cline', 'Cline'], ['roo-code', 'Roo Code'], ['continuedev', 'Continue'],
  ['gptscript', 'GPTScript'], ['flowise', 'Flowise'], ['dify', 'Dify'], ['n8n-ai', 'n8n']
]);

const OPENAI_GPTBOT = ['132.196.86.0/24', '172.182.202.0/25', '172.182.207.0/25', '20.125.66.80/28', '20.171.206.0/24', '20.171.207.0/24', '4.227.36.0/25', '52.230.152.0/24', '74.7.175.128/25', '74.7.227.0/25', '74.7.227.128/25', '74.7.228.0/25', '74.7.230.0/25', '74.7.241.0/25', '74.7.241.128/25', '74.7.242.0/25', '74.7.243.128/25', '74.7.244.0/25'];
// One file covers ClaudeBot, Claude-User and Claude-SearchBot.
const ANTHROPIC_BOTS = ['216.73.216.0/22', '153.61.208.192/27', '34.152.124.140/32', '34.153.21.190/32', '34.162.27.34/32', '34.162.86.102/32', '34.162.90.102/32', '34.162.111.78/32', '34.162.153.71/32', '34.162.191.81/32', '34.162.230.222/32', '34.162.244.71/32', '34.186.252.4/32', '136.79.143.251/32', '136.83.20.215/32'];
const PERPLEXITY_BOT = ['3.41.218.160/29', '3.222.232.239/32', '3.224.62.45/32', '18.97.1.228/32', '18.97.9.96/29', '18.210.92.235/32', '107.20.236.150/32'];
const PERPLEXITY_USER = ['18.97.43.80/29', '34.193.163.52/32', '44.208.221.197/32'];
const GOOGLE_DNS = ['.googlebot.com', '.google.com', '.googleusercontent.com'];

/**
 * What each operator publishes so that a claimed crawler can be told from an impersonator.
 * Data only: nothing here performs a lookup. `ranges` is a snapshot taken on `asOf` and goes
 * stale; `source` is the operator's file, which is the authority. An empty `ranges` with a
 * `source` means the published list is too large or too volatile to carry in the package.
 * `robotsOnly` marks a token that only appears in robots.txt: it never sends a request.
 */
const VERIFIABLE_CRAWLERS = {
  'GPTBot': { operator: 'OpenAI', ranges: OPENAI_GPTBOT, dns: [], source: 'https://openai.com/gptbot.json', asOf: '2026-12-17' },
  'ChatGPT-User': { operator: 'OpenAI', ranges: [], dns: [], source: 'https://openai.com/chatgpt-user.json', asOf: '2026-12-17' },
  'OAI-SearchBot': { operator: 'OpenAI', ranges: [], dns: [], source: 'https://openai.com/searchbot.json', asOf: '2026-12-17' },
  'ClaudeBot': { operator: 'Anthropic', ranges: ANTHROPIC_BOTS, dns: [], source: 'https://claude.com/crawling/bots.json', asOf: '2026-12-17' },
  'Claude-User': { operator: 'Anthropic', ranges: ANTHROPIC_BOTS, dns: [], source: 'https://claude.com/crawling/bots.json', asOf: '2026-12-17' },
  'Claude-SearchBot': { operator: 'Anthropic', ranges: ANTHROPIC_BOTS, dns: [], source: 'https://claude.com/crawling/bots.json', asOf: '2026-12-17' },
  'PerplexityBot': { operator: 'Perplexity', ranges: PERPLEXITY_BOT, dns: [], source: 'https://www.perplexity.ai/perplexitybot.json', asOf: '2026-12-17' },
  'Perplexity-User': { operator: 'Perplexity', ranges: PERPLEXITY_USER, dns: [], source: 'https://www.perplexity.ai/perplexity-user.json', asOf: '2026-12-17' },
  'GoogleOther': { operator: 'Google', ranges: [], dns: GOOGLE_DNS, source: 'https://developers.google.com/static/search/apis/ipranges/special-crawlers.json', asOf: '2026-12-17' },
  'Google-Extended': { operator: 'Google', ranges: [], dns: [], source: 'https://developers.google.com/search/docs/crawling-indexing/overview-google-crawlers', asOf: '2026-12-17', robotsOnly: true },
  'Applebot-Extended': { operator: 'Apple', ranges: [], dns: ['.applebot.apple.com'], source: 'https://search.developer.apple.com/applebot.json', asOf: '2026-12-17', robotsOnly: true },
  'Amazonbot': { operator: 'Amazon', ranges: [], dns: [], source: 'https://developer.amazon.com/amazonbot/ip-addresses/', asOf: '2026-12-17' },
  'meta-externalagent': { operator: 'Meta', ranges: [], dns: [], source: 'https://developers.facebook.com/docs/sharing/webmasters/web-crawlers', asOf: '2026-12-17' },
  'meta-externalfetcher': { operator: 'Meta', ranges: [], dns: [], source: 'https://developers.facebook.com/docs/sharing/webmasters/web-crawlers', asOf: '2026-12-17' },
  'Bytespider': { operator: 'ByteDance', ranges: [], dns: [], source: 'https://support.bytespider.net/', asOf: '2026-12-17' },
  'CCBot': { operator: 'Common Crawl', ranges: [], dns: [], source: 'https://commoncrawl.org/ccbot', asOf: '2026-12-17' },
  'DuckAssistBot': { operator: 'DuckDuckGo', ranges: [], dns: [], source: 'https://duckduckgo.com/duckduckgo-help-pages/results/duckassistbot/', asOf: '2026-12-17' },
  'MistralAI-User': { operator: 'Mistral', ranges: [], dns: [], source: 'https://docs.mistral.ai/robots/', asOf: '2026-12-17' }
};

/**
 * @param {string} pathLower decoded, lower-cased path
 * @param {RegExp|null} scriptExt
 * @returns {string|null} identifier of the trap that matched
 */
function scannerPath(pathLower, scriptExt) {
  if (pathLower.indexOf('/.') !== -1 && pathLower.indexOf('/.well-known/') !== 0 && TRAP_DOTFILE.test(pathLower)) return 'scanner.dotfile';
  if (TRAP_PATH.test(pathLower)) return 'scanner.path';
  if (scriptExt !== null && scriptExt.test(pathLower)) return 'scanner.script-extension';
  if (WINDOWS_DEVICE.test(pathLower)) return 'scanner.device-name';
  return null;
}

function attackTool(ua) { const m = ATTACK_TOOLS.exec(ua); return m ? m[0].toLowerCase() : null; }

/** @returns {string|null} the matched token, lower-cased */
function aiCrawler(ua) { const m = AI_CRAWLERS.exec(ua); return m ? m[0].toLowerCase() : null; }

/** @returns {string|null} the name the operator publishes, the key of VERIFIABLE_CRAWLERS where there is one */
function aiCrawlerName(ua) {
  const token = aiCrawler(ua);
  if (token === null) return null;
  const name = AI_CRAWLER_NAMES.get(token);
  return name === undefined ? token : name;
}

/**
 * An agent framework that names itself in the User-Agent. This says what is calling, not what to do about it.
 * @returns {string|null} the framework's name
 */
function genericAiAgent(ua) {
  const m = AI_AGENTS.exec(ua);
  if (m === null) return null;
  const token = m[0].toLowerCase();
  const name = AI_AGENT_NAMES.get(token);
  return name === undefined ? token : name;
}

module.exports = { scannerPath, attackTool, aiCrawler, aiCrawlerName, genericAiAgent, compileExtensions, DEFAULT_SCRIPT_EXTENSIONS, VERIFIABLE_CRAWLERS };
