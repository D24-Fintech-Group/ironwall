'use strict';

/**
 * Code-execution and file-access signatures: OS command injection, server-side
 * code injection, path traversal and file inclusion, unsafe deserialisation,
 * JNDI/Log4Shell-style lookups, XXE.
 *
 * Command-injection rules deliberately avoid matching bare English words
 * ("find", "kill", "sleep", "last", "who") after a separator: a rule only fires
 * when the command is followed by the kind of argument a shell command takes.
 */

const { LOC } = require('../loc');

const SUBSHELL_CMDS = 'id|whoami|uname|cat|ls|dir|curl|wget|sleep|ping|nslookup|dig|host|echo|printenv|env|set|pwd|hostname|ifconfig|ip|ps|nc|ncat|netcat|bash|sh|zsh|dash|python[23]?|perl|ruby|php|node|touch|rm|mv|cp|chmod|chown|base64|expr|printf|which|whereis|date|uptime|who|last|head|tail|more|less|grep|awk|sed|find|xxd|od|tar|zip|gzip|openssl|ssh|scp|telnet|ftp|tftp|kill|pkill|nohup|crontab|mkfifo|mknod|busybox|powershell|cmd';

// What a bypass generator writes where a shell wants a space: blanks, the "+" of a form-encoded
// space, and an inline C-style comment (a shell reads "/**/" as a glob, not as nothing, but the
// filters these payloads are written against read it as a separator). Every run is bounded: an
// unbounded "\s*" would be rescanned from every offset of a flood of line breaks, which is
// quadratic.
const G = '(?:[\\s+]|/\\*[\\w*]{0,8}\\*/)';
const SEP = '(?:[;&|\\n\\r]{1,2})' + G + '{0,6}(?:[\\w/.-]{0,24}/)?';
// Commands worth running with no arguments at all; used where the shape has to end the value.
const BARE = '(?:id|whoami|pwd|hostname|uname|uptime|ifconfig|ipconfig|netstat|printenv|dir|ls|ps|df|env|who)\\b';

module.exports = [
  // ---- sensitive files (command injection targets and local file inclusion) ---------------------------
  { id: 'lfi.system-file', s: 5, l: 1,
    lits: ['/etc/', '/proc/', 'win.ini', 'boot.ini', 'system.ini', 'system32', '/root/', 'secrets/'],
    d: 'operating-system secret or account file',
    re: /\/etc\/(?:passwd|shadow|group|gshadow|sudoers|ld\.so\.preload|ssl\/private|ssh\/\w|kubernetes\/\w)|\/proc\/(?:self|thread-self|\d{1,7})\/(?:environ|cmdline|maps|mem|fd\/\d|cwd|exe|root|status|stat|mounts|mountinfo|net\/\w|cgroup|limits)|\/proc\/kcore\b|(?:^|[\\\/])(?:win\.ini|boot\.ini|system\.ini)\b|\bsystem32[\\\/](?:drivers[\\\/]etc[\\\/]hosts|config[\\\/]sam|cmd\.exe)|\/root\/\.(?:ssh\/|bash_history|aws\/|kube\/|docker\/|gnupg\/|netrc|npmrc|pgpass|my\.cnf|git-credentials)|\/(?:var\/)?run\/secrets\/\w/ },

  { id: 'lfi.home-secret', s: 4, l: 1, lits: ['/home/', '/users/'],
    d: 'credential file in a home directory',
    re: /\/(?:home|users)\/[\w.-]{1,32}\/\.(?:ssh\/|bash_history|aws\/|kube\/|docker\/|gnupg\/|netrc|npmrc|pgpass|my\.cnf|git-credentials)/ },

  { id: 'lfi.system-path-value', s: 5, l: 1, lits: ['/etc/', '/proc/', '/var/log/', 'system32'],
    d: 'value that is an operating-system path',
    re: /^(?:file:\/\/)?(?:\/etc\/(?:hosts|issue|motd|crontab|fstab|resolv\.conf|hostname|environment|profile|bashrc|os-release|nginx\/|apache2\/|httpd\/|mysql\/|php|redis|docker\/|rancher\/)|\/var\/log\/\w|\/proc\/(?:version|cpuinfo|meminfo|mounts|sched_debug|net\/)|[a-z]:[\\\/]windows[\\\/]system32[\\\/])/ },

  { id: 'lfi.system-path', s: 3, l: 1, lits: ['/etc/', '/proc/', '/var/log/', 'system32'],
    d: 'reference to an operating-system path',
    re: /\/etc\/(?:hosts|issue|motd|crontab|fstab|resolv\.conf|hostname|environment|profile|bashrc|os-release|nginx\/\w|apache2\/\w|httpd\/\w|mysql\/\w|php\w{0,4}[\/.]|redis\w{0,8}[\/.]|docker\/\w|rancher\/\w)|\/var\/log\/(?:auth\.log|secure|messages|syslog|wtmp|lastlog|nginx\/|apache2?\/|httpd\/)|\/proc\/(?:version|cpuinfo|meminfo|mounts|sched_debug|net\/(?:arp|route|tcp))\b/ },

  // ---- OS command injection (decoded form with line breaks preserved) ----------------------------------
  { id: 'cmdi.subshell', s: 4, l: 1, v: 'd1', lits: ['$('],
    d: 'command substitution',
    re: new RegExp('\\$\\(\\s*(?:[\\w/.-]{0,24}/)?(?:' + SUBSHELL_CMDS + ')\\b[^)]{0,200}\\)') },

  { id: 'cmdi.backtick', s: 3, l: 1, v: 'd1', lits: ['`'],
    d: 'backtick command substitution',
    re: new RegExp('`\\s*(?:[\\w/.-]{0,24}/)?(?:' + SUBSHELL_CMDS + ')\\b[^`]{0,200}`') },

  // A backticked command is also how a code span is written, and a code span inside running text
  // is ordinary: there someone really is quoting a command, and the weak score above is all it is
  // worth. A value that is nothing but the code span is read further, but only for two things it
  // can say: a fetch of a host, or one of the machine questions a shell answers with no argument
  // at all. Everything else a reader would quote -- "`ls -la`", "`code`", "`npm start`" -- is
  // outside both lists, which is why they are written out rather than taken from SUBSHELL_CMDS.
  { id: 'cmdi.backtick-value', s: 4, l: 2, v: 'd1', lits: ['`'],
    d: 'value that is nothing but a backticked fetch or machine question',
    re: new RegExp('^' + G + '{0,4}`' + G + '{0,4}(?:[\\w/.-]{0,24}/)?(?:' +
      '(?:curl|wget|fetch|lwp-download|lwp-request|tftp|ftp|scp|sftp|rsync|nc|ncat|netcat|socat|telnet|ssh|nslookup|dig|ping6?)' + G +
      '{1,6}(?:-{1,2}[\\w-]{1,20}(?:(?:=|' + G + '{1,6})[\\w.:/-]{1,60})?' + G + '{1,6}){0,4}(?:https?://|ftp://|[\\w-]{1,60}(?:\\.[\\w-]{1,60}){1,6}|\\d{1,3}(?:\\.\\d{1,3}){3})[^`]{0,120}' +
      '|(?:id|whoami|uname|hostname|pwd|uptime|ifconfig|ipconfig|netstat|printenv|systeminfo|tasklist|lsb_release|lscpu|nproc)(?:' + G + '{1,4}-{1,2}[\\w-]{1,12}){0,3}' +
      ')' + G + '{0,4}`' + G + '{0,4}$') },

  { id: 'cmdi.chain-read', s: 5, l: 1, v: 'd1', lits: [';', '|', '&'], flag: 'crlf',
    and: ['cat', 'head', 'tail', 'more', 'less', 'nl', 'tac', 'strings', 'xxd', 'od', 'base64', 'sort', 'rev', 'vi', 'nano'],
    d: 'chained command reading a file',
    re: new RegExp(SEP + '(?:cat|head|tail|more|less|nl|tac|strings|xxd|od|base64|sort|rev|vi|vim|nano)' + G + '{1,6}(?:-{1,2}[\\w-]{1,20}' + G + '{1,6}){0,3}[\\w.~/-]{0,80}/[\\w.~/-]{1,80}') },

  { id: 'cmdi.chain-net', s: 5, l: 1, v: 'd1', lits: [';', '|', '&'], flag: 'crlf',
    and: ['wget', 'curl', 'fetch', 'lwp-', 'tftp', 'ftp', 'scp', 'rsync', 'nc', 'netcat', 'socat', 'telnet', 'ssh', 'nslookup', 'dig', 'host'],
    d: 'chained network command',
    re: new RegExp(SEP + '(?:wget|curl|fetch|lwp-download|lwp-request|tftp|ftp|scp|sftp|rsync|nc|ncat|netcat|socat|telnet|ssh|nslookup|dig|host)' + G + '{1,6}(?:-{1,2}[\\w-]{1,20}(?:(?:=|' + G + '{1,6})[\\w.:/-]{1,60})?' + G + '{1,6}){0,4}(?:https?://|ftp://|[\\w-]{1,60}(?:\\.[\\w-]{1,60}){1,6}|\\d{1,3}(?:\\.\\d{1,3}){3}|\\$[\\w{(])') },

  { id: 'cmdi.chain-fileop', s: 5, l: 1, v: 'd1', lits: [';', '|', '&'], flag: 'crlf',
    and: ['rm', 'mv', 'cp', 'chmod', 'chown', 'chgrp', 'ln', 'touch', 'mkdir', 'rmdir', 'dd', 'mkfifo', 'mknod', 'kill', 'useradd', 'adduser', 'usermod', 'passwd', 'crontab', 'systemctl', 'service', 'iptables', 'mount'],
    d: 'chained file or process command',
    re: new RegExp(SEP + '(?:rm|mv|cp|chmod|chown|chgrp|ln|touch|mkdir|rmdir|dd|mkfifo|mknod|kill|pkill|killall|useradd|adduser|usermod|passwd|crontab|systemctl|service|iptables|mount|umount)' + G + '{1,6}(?:[-/~$*]|\\d{3,4}' + G + '{1,6}/|[a-z]:\\\\|if=|of=)') },

  { id: 'cmdi.chain-recon', s: 5, l: 1, v: 'd1', lits: [';', '|', '&'], flag: 'crlf',
    and: ['whoami', 'printenv', 'ifconfig', 'ipconfig', 'systeminfo', 'tasklist', 'uname', 'lsb_release', 'nproc', 'lscpu', 'dmesg', 'netstat', 'pwd', 'id', 'ls', 'ps', 'df', 'dir', 'type', 'env', 'who', 'set', 'ping', 'net', 'reg', 'sc'],
    d: 'chained reconnaissance command',
    re: new RegExp(SEP + '(?:(?:whoami|printenv|ifconfig|ipconfig|systeminfo|tasklist|uname|lsb_release|nproc|lscpu|dmesg|netstat|pwd)\\b' + G + '{0,4}(?:(?:-{1,2}[\\w-]{1,20}|/\\w{1,12})' + G + '{0,4}){0,3}(?:[;&|\\n\\r#>)]|$)' +
      '|(?:id|ls|ps|df|dir|env|who)' + G + '{1,6}(?:-{1,2}\\w{1,12}|aux|/\\w)' +
      '|(?:dir|type)' + G + '{1,6}(?:[a-z]:[\\\\/]|\\\\\\\\)' +
      '|(?:env|printenv|set)' + G + '{0,4}\\|' + G + '{0,4}\\w' +
      '|(?:ping6?)' + G + '{1,6}(?:-[a-z]' + G + '{0,4}\\d{0,6}' + G + '{1,6}){1,3}[\\w.:-]{1,80}' +
      '|net\\s+(?:user|localgroup|group|view|share|use|start|stop|accounts)\\b|reg\\s+(?:query|add|delete|save)\\b|sc\\s+(?:query|create|start|stop|config)\\b)') },

  // A parameter, then a separator, then a command that needs no arguments to be worth running.
  // Prose is kept out by what stands in front of the separator: one token without spaces, or
  // nothing at all. "Please call me; id is 42" has a sentence there and does not match.
  // What follows the command has to end the value (or start another such command): a separated
  // list of plain words -- "name;id;email" -- is a column list, not a chain.
  { id: 'cmdi.param-command', s: 4, l: 2, v: 'd1', lits: [';', '|', '&'], flag: 'crlf',
    d: 'parameter followed by a bare command',
    re: new RegExp('^[^\\s;&|<>$`]{0,120}' + G + '{0,2}(?:[;&|\\n\\r]{1,2})' + G + '{0,4}' + BARE +
      '(?:' + G + '{0,4}[;&|\\n\\r]{1,2}' + G + '{0,4}' + BARE + '){0,4}' + G + '{0,4}(?:[#>)]|[;&|\\n\\r]{0,2}' + G + '{0,4}$)') },

  { id: 'cmdi.chain-logic', s: 3, l: 1, v: 'd1', lits: ['&&', '||'],
    d: 'short command joined with && or ||',
    re: new RegExp('(?:&&|\\|\\|)' + G + '{0,4}(?:id|ls|ps|env|who|whoami|pwd|dir|df|uname|hostname)\\b' + G + '{0,4}(?:[;&|#)]|$)') },

  { id: 'cmdi.chain-sleep', s: 4, l: 1, v: 'd1', lits: [';', '|', '&'], flag: 'crlf', and: ['sleep'],
    d: 'chained sleep used for blind detection',
    re: new RegExp(SEP + 'sleep' + G + '{1,6}\\d{1,5}' + G + '{0,4}(?:[;&|\\n\\r#)]|$)') },

  { id: 'cmdi.chain-interp', s: 5, l: 1, v: 'd1', lits: [';', '|', '&'], flag: 'crlf',
    and: ['sh', 'python', 'perl', 'ruby', 'php', 'node', 'lua', 'awk', 'tclsh', 'expect', 'powershell', 'pwsh', 'cmd', 'certutil', 'bitsadmin', 'wmic', 'rundll32', 'regsvr32', 'mshta', 'wscript', 'cscript', 'msiexec', 'schtasks', 'echo', 'eval', 'exec', 'source', 'export', 'nohup', 'xargs', 'env', 'busybox'],
    d: 'chained shell or interpreter',
    re: new RegExp(SEP + '(?:(?:ba|z|k|c|da|tc|a|fi)?sh' + G + '{0,4}(?:-[a-z]{1,6}' + G + '|$|[;&|<>])' +
      '|(?:python[23]?|perl|ruby|php|node|lua|awk|gawk|tclsh|expect)' + G + '{1,6}-[a-z]{1,8}' + G +
      '|(?:powershell|pwsh|cmd|certutil|bitsadmin|wmic|rundll32|regsvr32|mshta|wscript|cscript|msiexec|schtasks)(?:\\.exe)?' + G + '{1,6}[/-]?\\w' +
      '|echo' + G + '{1,6}[^\\n]{0,60}?[>|]|eval' + G + '{1,6}["\'$`]|exec' + G + '{1,6}/|source' + G + '{1,6}[/~.]|export' + G + '{1,6}\\w{1,40}=|nohup' + G + '{1,6}\\w|xargs' + G + '{1,6}\\w|env' + G + '{1,6}\\w{1,40}=|busybox' + G + '{1,6}\\w)') },

  { id: 'cmdi.shell-path', s: 3, l: 1, lits: ['/bin/'],
    d: 'path of a shell or system command (weak alone: such paths also appear in error messages and script headers)',
    re: /\/(?:usr\/)?(?:local\/)?s?bin\/(?:(?:ba|z|k|c|da|tc|a)?sh|cat|ls|id|nc|rm|cp|mv|echo|ping|busybox|env|python\d?|perl|curl|wget)\b/ },

  { id: 'cmdi.shell-primitive', s: 5, l: 1,
    lits: ['/dev/tcp', '/dev/udp', 'mkfifo', 'nc ', 'nc+', 'nc/*', 'ncat', 'netcat', 'socat', 'bash -', 'sh -', 'python', 'perl -', 'ruby -', 'php -', 'node -e', 'powershell', 'cmd.exe', 'cmd /', 'certutil', 'bitsadmin', 'mshta', 'rundll32', 'regsvr32', 'wscript', 'cscript', 'invoke-', 'iex', 'downloadstring', 'downloadfile', 'frombase64string', 'new-object'],
    d: 'reverse-shell or download-and-run primitive',
    re: new RegExp('/dev/(?:tcp|udp)/[\\w.-]{1,80}/\\d{1,5}' +
      '|\\bmkfifo' + G + '{1,4}/?[\\w./-]{1,80}' +
      '|\\b(?:nc|ncat|netcat)' + G + '{1,4}(?:-[a-z]{1,6}' + G + '{1,4}){0,4}-[a-z]{0,4}[ec]\\b' +
      '|\\bsocat' + G + '{1,4}[\\w:.,/-]{0,60}(?:exec|tcp|system)' +
      '|\\b(?:ba|z|k|da)?sh' + G + '{1,4}-(?:c|i|ic|li)\\b' +
      '|\\bpython[23]?' + G + '{1,4}-c' + G + '{1,4}["\']?' + G + '{0,2}(?:import|exec|eval|print|__import__|from)\\b' +
      '|\\bperl' + G + '{1,4}-(?:e|mio)\\b|\\bruby' + G + '{1,4}-(?:e|rsocket)\\b|\\bphp' + G + '{1,4}-r\\b|\\bnode' + G + '{1,4}-e\\b' +
      '|\\bpowershell(?:\\.exe)?' + G + '{1,4}(?:-\\w{1,20}' + G + '{1,4}){0,5}-(?:e|enc|encodedcommand|c|command|nop|w|windowstyle|ep|executionpolicy)\\b' +
      '|\\bcmd(?:\\.exe)?' + G + '{0,2}/[ck]\\b' +
      '|\\bcertutil(?:\\.exe)?' + G + '{1,4}-(?:urlcache|decode|encode)' +
      '|\\bbitsadmin' + G + '{1,4}/transfer' +
      '|\\b(?:mshta|rundll32|regsvr32|wscript|cscript)(?:\\.exe)?' + G + '{1,4}[\\w"\'/\\\\.-]' +
      '|\\binvoke-(?:expression|webrequest|restmethod|command|shellcode|mimikatz)\\b' +
      '|\\biex' + G + '{0,2}\\(|\\bdownload(?:string|file|data)' + G + '{0,2}\\(|\\bfrombase64string' + G + '{0,2}\\(' +
      '|\\bnew-object' + G + '{1,4}(?:system\\.)?net\\.(?:webclient|sockets)') },

  // The literal is just "()": the brace may be held off by a comment or a line break.
  { id: 'cmdi.shellshock', s: 5, l: 1, lits: ['()'], and: ['};'],
    d: 'Shellshock function definition',
    re: new RegExp('\\(' + G + '{0,4}\\)' + G + '{0,4}\\{[^}]{0,40}\\}' + G + '{0,4};') },

  { id: 'cmdi.obfuscation', s: 5, l: 1,
    lits: ['$ifs', '${ifs', '{cat,', '{ls,', '{id,', '{wget,', '{curl,', '{nc,', '{bash,', '{sh,', '{echo,', '{rm,', '{touch,', '{ping,', '{sleep,', '/??'],
    d: 'shell obfuscation (IFS, brace expansion, glob paths)',
    re: /\$\{?ifs\b\}?|\{(?:cat|ls|id|wget|curl|nc|bash|sh|echo|rm|touch|ping|sleep),(?:[\/~.$-]|https?:)[^}\s]{0,80}\}|\/\?{2,}\/[\w?*]{1,12}/ },

  { id: 'cmdi.redirect', s: 4, l: 1, lits: ['>', '<'], and: ['/dev/', '/tmp/', '/var/', '/etc/', '/proc/', '2>&1'],
    d: 'shell redirection to a system path',
    re: /(?:^|\s)[012]?>{1,2}&?\s?(?:\/dev\/(?:null|tcp|udp)|\/tmp\/|\/var\/|\/etc\/)|\s<\s?\/(?:etc|proc|dev)\/|\b2>&1\b/ },

  { id: 'cmdi.windows-env', s: 3, l: 1,
    lits: ['%systemroot', '%windir', '%systemdrive', '%programfiles', '%appdata', '%comspec', '%userprofile', '%temp%'],
    d: 'Windows environment variable expansion',
    re: /%(?:systemroot|windir|systemdrive|programfiles|appdata|comspec|userprofile|temp)%/ },

  // ---- server-side code injection ------------------------------------------------------------------------
  { id: 'code.node-critical', s: 5, l: 1,
    lits: ['require', 'import(', 'child_process', 'mainmodule', 'process.', 'global.', 'globalthis.', 'constructor', 'function(', 'function (', 'module.'],
    d: 'Node.js code injection',
    re: /\b(?:require|import)\s?\(\s?["'`](?:node:)?(?:child_process|fs|fs\/promises|net|os|vm|http|https|http2|dgram|dns|tls|cluster|worker_threads|module|process|inspector|repl|v8)["'`]\s?\)|\bprocess\s?\.\s?(?:mainmodule|binding|dlopen|_linkedbinding)\b|\bchild_process\b|\bglobal(?:this)?\s?\.\s?(?:process|require|module)\b|\bconstructor\s?\.\s?constructor\s?\(|\bconstructor\s?\[\s?["'`]constructor["'`]\s?\]|\bfunction\s?\(\s?["'`]\s?return\s(?:process|this|global|require)|\bmodule\s?\.\s?constructor\s?\.\s?_load\b|\breturn\sprocess\s?\./ },

  { id: 'code.node-api', s: 4, l: 1,
    lits: ['process.', 'execsync', 'spawnsync', 'execfile', 'readfilesync', 'writefilesync', 'readdirsync', 'unlinksync', 'appendfilesync', 'createreadstream', 'createwritestream', '__dirname', '__filename'],
    d: 'Node.js runtime API reference',
    re: /\bprocess\s?\.\s?(?:env\s?[.\[]|kill\s?\(|exit\s?\(|abort\s?\(|chdir\s?\(|setuid\s?\(|execpath\b|argv\b|execargv\b|report\b)|\b(?:execsync|spawnsync|execfilesync|execfile)\s?\(\s?["'`]|\b(?:readfilesync|writefilesync|readdirsync|unlinksync|appendfilesync|createreadstream|createwritestream)\s?\(|\b__(?:dirname|filename)\b/ },

  { id: 'code.php', s: 5, l: 1,
    lits: ['<?php', '<?=', 'phpinfo', 'base64_decode', 'shell_exec', 'passthru', 'proc_open', 'pcntl_exec', 'allow_url_', 'auto_prepend_file', 'auto_append_file', 'php://', 'gzinflate', 'gzuncompress', 'str_rot13', 'call_user_func', 'create_function', 'file_put_contents', '$_get', '$_post', '$_request', '$_server', '$_cookie', '$_files', '$_env', '$_session', 'move_uploaded_file', 'fsockopen', 'curl_exec', 'eval(', 'assert(', 'system('],
    d: 'PHP code injection',
    re: /<\?(?:php\b|=)|\bphpinfo\s?\(|\b(?:eval|assert|system|passthru|shell_exec|exec|popen|proc_open|pcntl_exec)\s?\(\s?(?:\$_|base64_decode|gzinflate|str_rot13|gzuncompress|["'][^"']{0,80}["']\s?\.\s?\$)|\b(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s?\(\s?(?:base64_decode|gzinflate|str_rot13|\$_|["'][a-z0-9+\/=]{24,})|\ballow_url_(?:include|fopen)\s?=|\bauto_(?:prepend|append)_file\s?=|\bphp:\/\/(?:input|filter|stdin|memory|temp|fd|output)|\$_(?:get|post|request|server|cookie|files|env|session)\s?\[|\b(?:shell_exec|passthru|proc_open|pcntl_exec|create_function|move_uploaded_file|fsockopen|curl_exec|file_put_contents)\s?\(|\bcall_user_func(?:_array)?\s?\(/ },

  { id: 'code.php-call', s: 4, l: 1, lits: ['system', 'passthru', 'shell_exec', 'proc_open', 'pcntl_exec', 'popen'], and: [';'],
    d: 'command-execution function called with a literal argument',
    re: /\b(?:system|passthru|shell_exec|proc_open|pcntl_exec|popen)\s?\(\s?["'][^"']{1,80}["']\s?(?:,[^()]{0,40})?\)\s?;/ },

  { id: 'code.java', s: 5, l: 1,
    lits: ['java.lang', 'getruntime', 'processbuilder', 'javax.script', 'scriptenginemanager', 'class.forname'],
    d: 'Java runtime execution',
    re: /\bjava\.lang\.(?:runtime|processbuilder|class|system|thread|reflect)\b|\bgetruntime\s?\(\s?\)\s?\.\s?exec\s?\(|\bnew\sprocessbuilder\s?\(|\bjavax\.script\.|\bscriptenginemanager\b|\bclass\.forname\s?\(/ },

  // ---- path traversal --------------------------------------------------------------------------------------
  { id: 'trav.dotdot-chain', s: 5, l: 1, lits: ['..'],
    d: 'directory traversal sequence',
    re: /(?:\.\.[\\\/]){3,}|(?:^|[\\\/=])\.\.[\\\/](?:etc|proc|var|usr|root|home|windows|winnt|boot|bin|sbin|dev|sys|tmp|opt|inetpub|web-inf|meta-inf)\b|\.\.;\/|(?<!\.)\.{3,8}[\\\/]{1,2}\.{2}|\.\.[\\\/]\.[\\\/]\.\.|\.\.[\\\/]{2,8}\.\./ },

  { id: 'trav.dotdot-double', s: 4, l: 1, lits: ['..'],
    d: 'two parent-directory references',
    re: /(?:\.\.[\\\/]){2}/ },

  { id: 'trav.dotdot', s: 3, l: 1, lits: ['..'],
    d: 'parent-directory reference',
    re: /(?:^|[\\\/\s"'=(,;:&?])\.\.[\\\/]/ },

  { id: 'trav.windows', s: 3, l: 1, lits: [':\\', '\\\\'],
    d: 'Windows system path or device path',
    re: /(?:^|[\s"'=(,;|&])[a-z]:\\(?:windows|winnt|inetpub)\b|\\\\[?.]\\|\\\\[\w.-]{1,60}\\(?:c|admin|ipc)\$/ },

  { id: 'lfi.wrapper', s: 5, l: 1,
    lits: ['file:', 'php:', 'zip:', 'phar:', 'glob:', 'expect:', 'ogg:', 'rar:', 'zlib:', 'compress.', 'netdoc:', 'jar:', 'res:', 'ms-its:', 'mhtml:', 'view-source:'],
    d: 'file-access URL scheme or stream wrapper',
    re: /(?:^|[\s"'=(,;|&])(?:file|php|zip|phar|glob|expect|ogg|rar|zlib|compress\.zlib|compress\.bzip2|res|ms-its|mhtml):\/{1,3}(?=[^\s\/])|(?:^|[\s"'=(,;|&])(?:netdoc|view-source):\S|(?:^|[\s"'=(,;|&])jar:(?:https?|file|ftp):/ },

  { id: 'lfi.sensitive-file', s: 4, l: 1,
    lits: ['.env', '.git', '.svn', '.hg', '.htpasswd', '.htaccess', '.aws', '.ssh', '.npmrc', '.netrc', '.ds_store', 'web.config', 'wp-config', 'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519', 'database.yml', 'secrets.yml', '.kube', '.docker', 'web-inf', 'meta-inf', '.bash_history', '.pgpass', '.my.cnf', 'tfstate', 'config.inc.php'],
    d: 'credential or configuration file',
    re: /(?:^|[\\\/])\.(?:env(?:\.[\w.-]{1,24})?|git\/(?:config|head|index|logs|objects|refs|packed-refs)|git-credentials|svn\/(?:entries|wc\.db)|hg\/(?:hgrc|store|dirstate)|htpasswd|htaccess|aws\/(?:credentials|config)|ssh\/(?:id_\w{1,12}|authorized_keys|known_hosts|config)|npmrc|netrc|pgpass|my\.cnf|bash_history|zsh_history|ds_store|kube\/config|docker\/config\.json|dockerenv)(?:$|[\\\/?#\s"'&])|(?:^|[\\\/])(?:web\.config|wp-config\.php|config\.inc\.php|database\.yml|secrets\.yml|id_(?:rsa|dsa|ecdsa|ed25519)|terraform\.tfstate(?:\.backup)?|web-inf\/(?:web\.xml|classes)|meta-inf\/(?:manifest\.mf|context\.xml))(?:$|[\\\/?#\s"'&])/ },

  { id: 'enc.null-byte', s: 5, l: 1, w: LOC.ALL & ~LOC.WS, flag: 'nul',
    d: 'NUL byte',
    re: /^/ },

  { id: 'enc.overlong-utf8', s: 5, l: 1, flag: 'overlong',
    d: 'overlong UTF-8 encoding',
    re: /^/ },

  // Scored low on purpose: an application that double-escapes its own output by mistake produces
  // this too, so it is evidence rather than a verdict. What it says is that the rules above read
  // a different string from the one a consumer that keeps decoding will read.
  { id: 'enc.still-encoded', s: 2, l: 1, flag: 'undecoded',
    d: 'still decoding after four rounds',
    re: /^/ },

  // ---- unsafe deserialisation ---------------------------------------------------------------------------------
  { id: 'deser.node-serialize', s: 5, l: 1, lits: ['_$$nd_func$$_'],
    d: 'node-serialize function marker',
    re: /_\$\$nd_func\$\$_/ },

  { id: 'deser.java', s: 5, l: 1, v: 'raw', lits: ['ro0ab', 'aced0005'],
    d: 'serialised Java object',
    re: /(?:^|[^A-Za-z0-9+\/])rO0AB[A-Za-z0-9+\/]{6}|(?:^|[^0-9a-fA-F])[aA][cC][eE][dD]0005[0-9a-fA-F]{4}/ },

  { id: 'deser.php', s: 4, l: 1, lits: ['o:', 'a:', 'c:'], and: [':{'],
    d: 'serialised PHP object',
    re: /(?:^|[\s"'=;:{])(?:o|c):\d{1,4}:"[\w\\]{1,100}":\d{1,4}:\{|(?:^|[\s"'=;{])a:\d{1,4}:\{(?:i:\d{1,6}|s:\d{1,6}:")/ },

  { id: 'deser.dotnet', s: 5, l: 1, v: 'raw',
    lits: ['aaeaaad', 'objectdataprovider', 'system.diagnostics', 'system.windows', 'system.management', '$type', 'typenamehandling'],
    d: '.NET deserialisation gadget',
    re: /(?:^|[^A-Za-z0-9+\/])AAEAAAD\/{5}|[oO]bject[dD]ata[pP]rovider|[sS]ystem\.(?:[wW]indows\.[dD]ata|[dD]iagnostics\.[pP]rocess|[mM]anagement\.[aA]utomation)|"\$type"\s*:\s*"[sS]ystem\.|[tT]ype[nN]ame[hH]andling/ },

  { id: 'deser.python', s: 5, l: 1, v: 'raw', lits: ['gasv', '__reduce', 'cposix', 'csubprocess', 'cbuiltins', 'cos '],
    d: 'Python pickle payload',
    re: /(?:^|[^A-Za-z0-9+\/])gASV[A-Za-z0-9+\/]{3}AAAAAAA|__reduce(?:_ex)?__|\bc(?:os|posix|subprocess|builtins|__builtin__)\s(?:system|popen|eval|exec|getattr)\b/ },

  { id: 'deser.yaml', s: 5, l: 1, lits: ['!!python', '!!ruby', '!!java', '!!js/', '!!org.', '!!com.', '!ruby/', 'tag:yaml.org'],
    d: 'YAML tag that instantiates objects',
    re: /!!(?:python\/(?:object|name|module)|ruby\/(?:object|hash|struct)|java\w{0,2}[.\/]|js\/(?:function|undefined|regexp)|org\.|com\.)|!ruby\/(?:object|hash)|!<tag:yaml\.org,2002:(?:python|js|java)/ },

  { id: 'deser.fastjson', s: 5, l: 1, lits: ['@type'],
    d: 'JSON auto-type gadget',
    re: /"@type"\s?:\s?"(?:com\.sun\.|org\.apache\.|java\.|javax\.|com\.alibaba\.|org\.springframework\.|com\.mchange\.|ch\.qos\.|org\.hibernate\.|oracle\.|com\.zaxxer\.)/ },

  { id: 'deser.react-flight', s: 5, l: 1, lits: ['constructor:constructor', ':__proto__', '__proto__:', '"_response"', '"then"'],
    d: 'React Server Components prototype-chain reference (React2Shell)',
    re: /\bconstructor\s?:\s?constructor\b|\$\d{1,6}:__proto__:|:__proto__:(?:then|constructor|value|_response)\b|"then"\s?:\s?"\$\d{1,6}:__proto__|"_response"\s?:\s?\{\s?"_prefix"/ },

  { id: 'deser.xml-decoder', s: 5, l: 1, lits: ['<java ', '<void ', 'xmldecoder', '<object class'],
    d: 'Java XMLDecoder payload',
    re: /<java\sversion\s?=|<object\sclass\s?=\s?["']java\.|<void\s(?:method|class|property|index)\s?=|java\.beans\.xmldecoder/ },

  // ---- JNDI / lookup injection ------------------------------------------------------------------------------------
  { id: 'jndi.lookup', s: 5, l: 1, v: 'jn', lits: ['${'],
    d: 'JNDI lookup (Log4Shell)',
    re: /\$\{\s*jndi\s*:|\bjndi\s*:\s*(?:ldaps?|rmi|dns|iiop|corba|nis|nds|https?)\s*:\/\// },

  { id: 'jndi.nested-lookup', s: 4, l: 1, v: 'd1', lits: ['${'],
    d: 'nested or obfuscated lookup expression',
    re: /\$\{[^{}]{0,40}\$\{|\$\{\s*(?:lower|upper|::-|env:[\w.-]{1,40}:-|sys:[\w.-]{1,40}:-|date:['"])/ },

  { id: 'jndi.text4shell', s: 5, l: 1, v: 'd1', lits: ['${script:', '${url:', '${dns:'],
    d: 'Commons Text string lookup (Text4Shell)',
    re: /\$\{\s*(?:script\s*:\s*[\w-]{1,20}\s*:|url\s*:\s*[\w-]{1,20}\s*:\s*\w{2,8}:|dns\s*:\s*(?:address|canonical-name|name)\s*\|)/ },

  { id: 'jndi.spring4shell', s: 5, l: 1, lits: ['class.', 'class[', 'classloader', '.pipeline.'],
    d: 'class-loader property traversal (Spring4Shell)',
    re: /\bclass\s?(?:\.|\[\s?["']?)\s?(?:module|classloader|protectiondomain)\b|\bclassloader\s?(?:\.|\[\s?["']?)\s?(?:resources|urls|parent|defaultassertionstatus)\b|\.pipeline\.first\.(?:pattern|suffix|directory|prefix|filedateformat)\b/ },

  // ---- XXE --------------------------------------------------------------------------------------------------------
  { id: 'xxe.entity', s: 5, l: 1, lits: ['<!entity', '<!doctype', 'xi:include', 'xmlns:xi', '<?xml-stylesheet'],
    d: 'XML external entity or inclusion',
    re: /<!entity\s|<!doctype\s[\w:.-]{1,60}\s?(?:system|public)\s?["']\s?(?:file|https?|ftp|php|expect|gopher|jar|netdoc|data):|<!doctype[^>\[]{0,200}\[|<xi:include\b|\bxmlns:xi\s?=|<\?xml-stylesheet\b/ },

  // ---- weak evidence, paranoid only (level 3) ----------------------------------------------------------------
  // The short payloads a scanner sends first. They carry no argument to confirm them, so the value
  // has to end right after the command, and the separator may not sit between two words ("name;id;email").
  { id: 'cmdi.chain-short', s: 3, l: 3, v: 'd1', w: LOC.ALL & ~LOC.COOKIE, lits: [';', '|', '&'],
    d: 'separator followed by a bare command at the end of the value',
    re: /(?:^|[\s'"`)\]}>=,:+*\/\\$])(?:;|\|{1,2}|&{1,2})[ \t]{0,4}(?:[\w.\/-]{0,24}\/)?(?:id|ls|dir|pwd|whoami|hostname|uname|uptime|df|ps|env|printenv|ipconfig|ifconfig|netstat|systeminfo|tasklist|route|arp|lsof|who)[ \t]{0,4}$/ },

  { id: 'cmdi.chain-bare', s: 3, l: 3, v: 'd1', w: LOC.ALL & ~LOC.COOKIE, lits: [';', '|', '&'],
    d: 'separator followed by a shell, network or interpreter command',
    re: /(?:^|[\s'"`)\]}>=,:+*\/\\$])(?:;|\|{1,2}|&{1,2})[ \t]{0,4}(?:[\w.\/-]{0,24}\/)?(?:curl|wget|nc|ncat|netcat|telnet|socat|nslookup|dig|ping6?|tftp|ftp|scp|sftp|rsync|ssh|(?:ba|z|k|c|da|tc|a)?sh|python[23]?|perl|ruby|php|node|lua|powershell|pwsh|cmd|certutil|bitsadmin|wmic|rundll32|regsvr32|mshta|wscript|cscript|schtasks|busybox|xargs|chmod|chown|mkfifo|crontab|systemctl|iptables|useradd|passwd)\b/ },

  { id: 'cmdi.newline-command', s: 3, l: 3, v: 'd1', w: LOC.QUERY | LOC.HEADER, flag: 'crlf',
    d: 'line break followed by a shell command',
    re: /[\r\n][ \t]{0,4}(?:[\w.\/-]{0,24}\/)?(?:id|ls|dir|pwd|whoami|uname|hostname|cat|curl|wget|nc|ncat|netcat|ping|nslookup|dig|python[23]?|perl|ruby|php|node|powershell|certutil|(?:ba|z|k|c|da)?sh|rm|chmod|touch|mkfifo|env|printenv)\b[ \t]{0,4}(?:[-\/~.$\w]|$)/ },

  // A UNC path naming a host outside the machine: "\\\\server\\share" with a bare NetBIOS name stays ordinary.
  { id: 'trav.unc-remote', s: 3, l: 3, lits: ['\\\\'],
    d: 'UNC path pointing at a named or numeric host',
    re: /\\\\(?:[\w-]{1,63}\.){1,6}[a-z]{2,24}[\\\/]|\\\\\d{1,3}(?:\.\d{1,3}){3}[\\\/]|\\\\[\w.-]{1,63}@/ },

  { id: 'trav.dotdot-only', s: 3, l: 3, w: LOC.NAME | LOC.FILE | LOC.PATH, lits: ['..'],
    d: 'value that is nothing but parent-directory references',
    re: /^\s?[\\\/]?\.{2,8}(?:[\\\/]\.{1,8}){0,8}[\\\/]?\s?$/ },

  { id: 'code.python', s: 3, l: 3,
    lits: ['__import__', 'os.system', 'os.popen', 'os.exec', 'os.spawn', 'subprocess.', 'pty.spawn', 'commands.getoutput', 'eval(', 'eval (', 'exec(', 'exec (', 'compile(', 'popen('],
    d: 'Python code-execution primitive',
    re: /\b__import__\s?\(|\bos\s?\.\s?(?:system|popen|execl?p?e?v?|spawn\w{0,6})\s?\(|\bsubprocess\s?\.\s?(?:run|call|check_output|check_call|popen|getoutput)\s?\(|\bcommands\s?\.\s?getoutput\s?\(|\bpty\s?\.\s?spawn\s?\(|\b(?:eval|exec|compile)\s?\(\s?["'`][^"'`]{1,80}["'`]\s?\)/ }
];
