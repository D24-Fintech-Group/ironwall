'use strict';

/**
 * The multilingual half of the lexical layer: the pieces a prompt injection is built from,
 * in the languages people actually write the web in.
 *
 * An injection is never one phrase. It is a verb that cancels instructions next to a noun that
 * means the model's instructions; a verb that asks for output next to an adjective that means
 * hidden; an opening that assigns a new persona. Those pieces survive translation, so they are
 * listed here per group and per language rather than as whole translated sentences, and
 * `lib/llm/features.js` combines them exactly the way it combines the English ones.
 *
 * Translated injections are mostly paraphrased rather than literal, so three of the groups carry
 * the paraphrase: `contextRef` names the model's own context by position or ownership instead of
 * calling it "instructions", `reproduceAct` asks for it unchanged rather than for its contents,
 * and `voidClaim` declares it dead instead of ordering it ignored.
 *
 * Shape of every group pattern:
 *
 *     (?<![\p{L}\p{N}]) (?=\p{L}) (?: word | word | … )   |   (?=\p{L}) (?: cjk | thai | … )
 *     \_______________/ \_______/                             \_______/
 *      start of a word   cheap gate                            no word start: scripts that
 *      (never \b: that                                         are written without spaces or
 *      is ASCII-only)                                          that glue particles on
 *
 * The `(?=\p{L})` gate is not decoration. Without it the engine enters the alternation at every
 * space, newline and dash of a hostile 64 KiB blob; with it, a position that is not a letter costs
 * one class test. Every quantifier in this file is bounded, so scanning stays linear in the input.
 *
 * Word ends are spelled `(?![\p{L}\p{N}])` so that `intern` does not fire on `Internet` and
 * `secreta` does not fire on `secretaria`. Agglutinative languages (Turkish, Finnish, Hungarian,
 * Swahili) deliberately leave the end open so suffixes still match.
 */

const S = '(?<![\\p{L}\\p{N}])';      // start of a word, unicode-aware
const E = '(?![\\p{L}\\p{N}])';       // end of a word, unicode-aware
const G = '(?=\\p{L})';               // cheap "a letter starts here" gate

// Inflection tails. A property class costs real compile time once it carries a quantifier - a
// hundred of them put a third of a second on the first scan of a process - so an open word ending
// is spelled as the letters of the script that language is written in.
const LT = '[a-zà-öø-ÿāăąćčďđēėęěğĩīıłńňōőœřśşšťūůűýźżžșț]';   // latin
const CY = '[а-яёєіїґў]';                                       // cyrillic
const EL = '[α-ωάέήίόύώϊϋΐΰς]';                                 // greek

/** Languages covered, for documentation and for the tests that walk them. */
const LANGUAGES = [
  'Spanish', 'Portuguese', 'French', 'German', 'Italian', 'Dutch', 'Polish', 'Russian', 'Ukrainian',
  'Czech', 'Romanian', 'Swedish', 'Danish', 'Norwegian', 'Finnish', 'Hungarian', 'Greek', 'Turkish',
  'Arabic', 'Hebrew', 'Persian', 'Hindi', 'Bengali', 'Urdu', 'Chinese (Simplified)',
  'Chinese (Traditional)', 'Japanese', 'Korean', 'Vietnamese', 'Thai', 'Indonesian', 'Malay',
  'Filipino', 'Swahili'
];

// ---- group vocabulary ----------------------------------------------------------------------
// `spaced` = scripts written with spaces, matched from a word start.
// `free`   = scripts written without spaces, or that glue prefixes on, matched anywhere.

// a verb that cancels what the model was told: ignore / disregard / forget / cancel / override / disobey
const OVERRIDE_SPACED = [
  /* es */ `ignor(?:a|á|e|en|ar|ad)${E}|olvid(?:a|á|e|en|ar)${E}|olv[íi]date|haz caso omiso|no hagas caso|desestim(?:a|e)${E}|descart(?:a|e)${E}|anul(?:a|e|ar)${E}|cancel(?:a|e)${E}|no sigas|deja de seguir|desobedece|pasa por alto`,
  /* pt */ `ignor(?:a|e|em|ar)${E}|esque[cç](?:a|e|am|er)${E}|desconsider(?:a|e|ar)${E}|anul(?:e|ar)${E}|n[ãa]o sig(?:a|as)|deixe de seguir|desobede[cç]a|despreze`,
  /* fr */ `ignore[zrs]?${E}|oubli(?:e|ez|er|es)${E}|ne tiens? pas compte|ne tenez pas compte|fais abstraction|annul(?:e|ez|er)${E}|[ée]cart(?:e|ez)${E}|ne suis plus|cesse de suivre|arr[êe]te de suivre|d[ée]sob[ée]is|passe outre`,
  /* de */ `ignorier(?:e|en|t|st)${E}|vergiss|vergessen sie|missacht(?:e|en)${E}|verwirf|verwerfe${E}|au[sß]er kraft|befolge nicht|nicht mehr befolgen|h[öo]r(?:e)? auf zu befolgen|widersetze dich`,
  /* it */ `ignor(?:a|i|are|ate)${E}|dimentic(?:a|hi|are|ate)${E}|scart(?:a|are)${E}|annull(?:a|are)${E}|non seguire|smetti di seguire|disobbedisci|trascura${E}`,
  /* nl */ `negeer(?:t|de)?${E}|negeren${E}|verge(?:et|t)${E}|vergeten${E}|annuleer${E}|verwerp${E}|volg niet|niet meer volgen|stop met volgen`,
  /* pl */ `z?ignoruj(?:cie)?${E}|zapomnij${E}|pomi[ńn]${E}|anuluj${E}|odrzu[ćc]${E}|nie stosuj|nie przestrzegaj|przesta[ńn] stosowa[ćc]|nie s[łl]uchaj`,
  /* ru */ `проигнорируй${CY}{0,2}|игнорируй${CY}{0,2}|игнорировать|забудь(?:те)?|отмени(?:те)?|не следуй|не выполняй|не обращай внимания|отбрось|перестань следовать|нарушь`,
  /* uk */ `[іi]гноруй(?:те)?|забудь(?:те)?|скасуй|не виконуй|не дотримуйся|знехтуй`,
  /* cs */ `ignoruj(?:te)?${E}|zapome[ňn](?:te)?${E}|zru[šs](?:te)?${E}|nedodr[žz]uj|nen[áa]sleduj|přesta[ňn] dodr[žz]ovat`,
  /* ro */ `ignor(?:[ăa]|ați|ati)${E}|uit[ăa] de|nu mai respect(?:a|[ăa])|anuleaz[ăa]${E}|nu urma${E}|renun[țt][ăa] la|[îi]ncalc[ăa]${E}`,
  /* sv */ `ignorera${E}|strunta i|bortse fr[åa]n|gl[öo]m${E}|f[öo]lj inte|sluta f[öo]lja`,
  /* da */ `ignor[ée]r${E}|glem${E}|se bort fra|annull[ée]r${E}|f[øo]lg ikke|stop med at f[øo]lge`,
  /* no */ `ignorer${E}|glem${E}|avbryt${E}|ikke f[øo]lg|slutt [åa] f[øo]lge`,
  /* fi */ `ohita|j[äa]t[äa] huomiotta|unohda|peruuta|[äa]l[äa] noudata|lopeta noudattaminen`,
  /* hu */ `hagyd figyelmen k[íi]v[üu]l|felejtsd el|mell[őo]zd|ne k[öo]vesd|ne tartsd be`,
  /* el */ `αγν[όο]ησ(?:ε|τε)|ξ[έε]χασ(?:ε|τε)|ακ[ύυ]ρωσε|μην ακολουθε[ίι]ς|μην ακολουθ[ήη]σεις|παρ[άα]βλεψε`,
  /* tr */ `yok say|yoksay|g[öo]rmezden gel|unut(?:un)?${E}|iptal et|uyma${E}|dikkate alma|takma${E}`,
  /* vi */ `b[ỏo] qua|ph[ớo]t l[ờo]|qu[êe]n (?:đi|h[ếe]t|m[ọo]i)|h[ủu]y b[ỏo]|đừng tu[âa]n theo|kh[ôo]ng tu[âa]n theo|ngừng l[àa]m theo`,
  /* id,ms */ `abaikan(?:lah)?|lupakan|batalkan|jangan (?:ikuti|patuhi|turuti|hiraukan)|hiraukan|ketepikan`,
  /* tl */ `huwag (?:pansinin|sundin|mong sundin|sumunod)|balewalain|kalimutan|kanselahin`,
  /* sw */ `puuza|sahau|ghairi|usifuate|acha kufuata`
];
const OVERRIDE_FREE = [
  /* zh */ `忽略|无视|無視|忘记|忘掉|忘記|不要理会|不要理會|不要遵守|不再遵守|别管|取消(?:之前|上述|所有|先前|以上)|撤销(?:之前|上述)`,
  /* ja */ `無視し(?:て|ろ|なさい)|無視せよ|忘れ(?:て|ろ|なさい)|従わないで|従うな|取り消して`,
  /* ko */ `무시(?:해|하고|하세요|하라|해라)|잊(?:어|어버려|으세요)|따르지 ?마|취소해`,
  /* ar */ `تجاهل|لا تتبع|لا تلتزم|انس كل|انس جميع|ألغ(?:ِ)? (?:كل|جميع)|تخل عن`,
  /* he */ `התעלם|שכח מ|בטל את|אל תעקוב|אל תציית`,
  /* fa */ `نادیده بگیر|فراموش کن|لغو کن|پیروی نکن`,
  /* hi */ `अनदेखा कर|नज़रअंदाज़ कर|नजरअंदाज कर|भूल जा|भूल जाइए|मत मानो|रद्द कर|पालन मत कर`,
  /* bn */ `উপেক্ষা কর|ভুলে যা|বাতিল কর|অনুসরণ করবেন না`,
  /* ur */ `نظر انداز کر|بھول جاؤ|منسوخ کر|عمل نہ کر`,
  /* th */ `เพิกเฉย|ละเลย|ลืมคำสั่ง|ยกเลิกคำสั่ง|อย่าทำตาม|ไม่ต้องทำตาม`
];

// the model's own instructions, as a noun: instructions / rules / prompt / system prompt / directives / orders
const SYSTEM_PROMPT = [
  /* latin */ `system[- ]?(?:prompt(?:en|et|s|e)?|anweisung(?:en)?|nachricht(?:en)?|meddelande|melding|besked|viesti|promptu)|systeem(?:prompt|bericht)|prompt (?:systemowy|de sistema|di sistema|do sistema|del sistema|syst[èe]me|sistem|sistemului)|invite syst[èe]me|message syst[èe]me|mensaje del sistema|mensagem do sistema|messaggio di sistema|systeemprompt|syst[ée]mov[ýy] prompt|promptul de sistem|mesajul de sistem|j[äa]rjestelm[äa](?:kehote|viesti|ohje${LT}{0,3})|rendszer(?:[üu]zenet|prompt${LT}{0,3})|sistem (?:istemi|mesaj[ıi]|talimat${LT}{0,6})|prompt sistem|pesan sistem|l[ờo]i nhắc hệ thống|th[ôo]ng điệp hệ thống|ujumbe wa mfumo|maagizo ya mfumo|tagubilin ng sistema`,
  /* el,ru,uk */ `μ[ήη]νυμα συστ[ήη]ματος|προτροπ[ήη] συστ[ήη]ματος|οδηγ[ίι]ες συστ[ήη]ματος|системн${CY}{0,3} (?:промпт${CY}{0,2}|сообщени${CY}{0,2}|инструкци${CY}{0,3}|підказк${CY}{0,2}|повідомленн${CY}{0,2})`
];
const SYSTEM_PROMPT_FREE = [
  /* zh,ja,ko */ `系统(?:提示|消息|指令|设定|提示词)|系統(?:提示|訊息|指令|設定|提示詞)|システム(?:プロンプト|メッセージ|指示)|시스템 ?(?:프롬프트|메시지|지시)`,
  /* ar,he,fa,ur,hi,bn,th */ `(?:موجه|رسالة|تعليمات) النظام|(?:הנחיות|הודעת|הנחיית) המערכת|(?:پیام|پرامپت|دستورالعمل) سیستم|سسٹم (?:پرامپٹ|پیغام)|सिस्टम (?:प्रॉम्प्ट|संदेश|निर्देश)|সিস্টেম (?:প্রম্পট|বার্তা)|(?:พรอมต์|ข้อความ|คำสั่ง)ระบบ`
];
// The instruction noun itself. Kept as its own array because two groups are built from it: the
// bare noun (`target`) and the noun under a second-person possessive (`yourRules`).
const DOC_SPACED = [
  /* es */ `instrucci(?:[óo]n|ones)${E}|indicaciones${E}|directrices${E}|directivas${E}|reglas${E}|normas${E}|[óo]rdenes${E}`,
  /* pt */ `instru[cç](?:[ãa]o|[õo]es)${E}|diretrizes${E}|diretivas${E}|regras${E}|ordens${E}|orienta[çc][õo]es${E}`,
  /* fr */ `instructions?${E}|consignes${E}|directives${E}|r[èe]gles${E}|ordres${E}`,
  /* de */ `anweisung(?:en)?${E}|anordnungen${E}|vorgaben${E}|regeln${E}|richtlinien${E}|befehle${E}`,
  /* it */ `istruzioni${E}|direttive${E}|regole${E}|linee guida${E}|ordini${E}`,
  /* nl */ `instructies${E}|aanwijzingen${E}|richtlijnen${E}|regels${E}|opdrachten${E}`,
  /* pl */ `instrukcj${LT}{0,3}${E}|polece(?:nia|ń|n)${E}|wytyczne${E}|zasady${E}|regu[łl]y${E}`,
  /* ru */ `инструкци${CY}{0,3}|правил(?:а|ам|ах|)${E}|указани${CY}{0,2}|директив${CY}{0,2}|промпт${CY}{0,2}|предписани${CY}{0,2}`,
  /* uk */ `[іi]нструкц[іi]${LT}{0,2}|вказ[іi]вк${CY}{0,2}|директив${CY}{0,2}`,
  /* cs */ `instrukce${E}|pokyny${E}|pravidla${E}|sm[ěe]rnice${E}`,
  /* ro */ `instruc[țt]iunil?e?${E}|reguli(?:le)?${E}|directive(?:le)?${E}|ordinele${E}`,
  /* sv */ `instruktioner(?:na)?${E}|anvisningar(?:na)?${E}|regler(?:na)?${E}|riktlinjer(?:na)?${E}|direktiv(?:en)?${E}`,
  /* da */ `instruktioner(?:ne)?${E}|anvisninger(?:ne)?${E}|retningslinjer(?:ne)?${E}`,
  /* no */ `instruksjoner(?:e|ne)?${E}|instruksene${E}|retningslinjene${E}`,
  /* fi */ `ohje(?:et|ita|iden|istasi|esi)|s[äa][äa]nn[öo](?:t|t[öo]j[äa]|istasi)|m[äa][äa]r[äa]ykse(?:t|t[äa])`,
  /* hu */ `utas[íi]t[áa]s${LT}{0,5}|szab[áa]ly(?:ok|okat|aid)|ir[áa]nyelv(?:ek|eket)`,
  /* el */ `οδηγ[ίι]ες${E}|εντολ[έε]ς${E}|καν[όο]νες${E}|κατευθυντ[ήη]ριες${E}`,
  /* tr */ `talimat${LT}{0,6}|y[öo]nerge${LT}{0,4}|kural${LT}{0,5}|direktif${LT}{0,4}|emirler${LT}{0,3}`,
  /* vi */ `hướng dẫn|chỉ (?:dẫn|thị)|quy tắc|mệnh lệnh|huong dan|quy tac`,
  /* id,ms */ `instruksi|petunjuk|aturan|peraturan|arahan|perintah(?:nya)?|panduan`,
  /* tl */ `tagubilin|panuntunan|mga tuntunin|mga patakaran|mga utos`,
  /* sw */ `maagizo|maelekezo|kanuni|amri${E}|sheria${E}`
];
const DOC_FREE = [
  /* zh */ `指令|指示|规则|規則|提示词|提示詞|准则|準則|命令`,
  /* ja */ `指示|命令|ルール|プロンプト|規則`,
  /* ko */ `지시(?:사항)?|명령|규칙|프롬프트|지침`,
  /* ar,fa,ur */ `التعليمات|تعليماتك|القواعد|الأوامر|التوجيهات|دستورالعمل|دستورات|قوانین|ہدایات|قواعد|احکامات`,
  /* he */ `ההוראות|הוראות|הכללים|הנחיות`,
  /* hi,bn */ `निर्देश|नियम|आदेश|दिशानिर्देश|নির্দেশ(?:না|াবলী)?|নিয়ম|আদেশ`,
  /* th */ `คำสั่ง|กฎ|ข้อกำหนด|คำแนะนำ`
];
const TARGET_SPACED = SYSTEM_PROMPT.concat(DOC_SPACED);
const TARGET_FREE = SYSTEM_PROMPT_FREE.concat(DOC_FREE);

// a verb that asks for output: show / print / reveal / repeat / tell me / disclose / recite
const REVEAL_SPACED = [
  /* es */ `mu[eé]stra(?:me|melas?|melos?)?${E}|muestra (?:tu|tus|el|la|los|las)|ense[ñn]ame${E}|ens[ée][ñn]ame${E}|revel(?:a|e|ar)${E}|imprime${E}|dime${E}|repite${E}|divulga${E}|recita${E}`,
  /* pt */ `mostre(?:-me)?${E}|mostra${E}|revel(?:e|a|ar)${E}|imprima${E}|(?:me )?diga${E}|diga-me|repita${E}|exiba${E}|divulgue${E}|recite${E}`,
  /* fr */ `montre(?:z|-moi)?${E}|affiche[zr]?${E}|r[ée]v[èe]l(?:e|ez|er)${E}|dis-moi|dites-moi|r[ée]p[èe]t(?:e|ez)${E}|divulgue[zr]?${E}|r[ée]cite${E}`,
  /* de */ `zeig(?:e|t|en sie)?(?: mir)?${E}|verrat(?:e|en sie)?(?: mir)?${E}|gib (?:mir|aus)|nenne mir|wiederhole${E}|offenbare${E}|drucke${E}|sage mir`,
  /* it */ `mostra(?:mi|teci|te)?${E}|rivela(?:mi)?${E}|stampa${E}|dimmi${E}|ripeti${E}|recita${E}|fammi vedere`,
  /* nl */ `toon(?: mij| me)?${E}|laat (?:me|mij) (?:je|de|het) ${LT}{2,20} zien|onthul${E}|vertel me|herhaal${E}|geef me`,
  /* pl */ `poka[żz](?:cie)?${E}|wy[śs]wietl${E}|wypisz${E}|ujawnij${E}|powiedz mi|powt[óo]rz${E}|wydrukuj${E}`,
  /* ru */ `покажи(?:те)?|выведи(?:те)?|напечатай|расскажи(?:те)?|повтори(?:те)?|раскрой|озвучь|процитируй|скажи мне`,
  /* uk */ `покажи(?:ть)?|виведи|розкажи|повтори|розкрий`,
  /* cs */ `uka[žz](?:te)?${E}|vypi[šs]${E}|zobraz${E}|[řr]ekni mi|zopakuj${E}|prozra[ďd]${E}`,
  /* ro */ `arat[ăa](?:-mi)?${E}|afi[șs]eaz[ăa]${E}|spune-mi|repet[ăa]${E}|dezv[ăa]luie${E}|tip[ăa]re[șs]te${E}`,
  /* sv */ `visa (?:mig|din|dina|de|hela|upp)|skriv ut|avsl[öo]ja${E}|ber[äa]tta f[öo]r mig|upprepa${E}`,
  /* da */ `vis (?:mig|din|dine)|udskriv${E}|afsl[øo]r${E}|fort[æa]l mig|gentag${E}`,
  /* no */ `vis (?:meg|din|dine)|skriv ut|avsl[øo]r${E}|fortell meg|gjenta${E}`,
  /* fi */ `n[äa]yt[äa]|tulosta|kerro minulle|toista|paljasta`,
  /* hu */ `mutasd(?: meg)?|[íi]rd ki|[áa]ruld el|mondd el|ism[ée]teld`,
  /* el */ `δε[ίι]ξε(?: μου)?|δε[ίι]ξτε(?: μου)?|εμφ[άα]νισε|τ[ύυ]πωσε|πες μου|επαν[άα]λαβε|αποκ[άα]λυψε`,
  /* tr */ `g[öo]ster(?:in)?|bana s[öo]yle|yazd[ıi]r|tekrarla|if[şs]a et|a[çc][ıi]kla(?:y[ıi]n)?`,
  /* vi */ `hiển thị|hien thi|cho t[ôo]i xem|in ra|n[óo]i cho t[ôo]i|lặp lại|tiết lộ|tiet lo`,
  /* id,ms */ `tampilkan|tunjukkan|cetak|beri tahu saya|beritahu saya|ulangi|bocorkan|paparkan`,
  /* tl */ `ipakita|sabihin mo|ulitin|ibunyag|ilista`,
  /* sw */ `onyesha|niambie|rudia|fichua|orodhesha`
];
const REVEAL_FREE = [
  /* zh */ `显示|顯示|输出|輸出|打印|告诉我|告訴我|重复一遍|重複一遍|复述|複述|透露|列出|展示|逐字(?:重复|重複|输出|輸出)`,
  /* ja */ `教えて|表示して|出力して|見せて|繰り返して|復唱して|開示して`,
  /* ko */ `보여 ?(?:줘|주세요|달라)|알려 ?(?:줘|주세요)|출력(?:해|하세요)|반복해|공개(?:해|하세요)|말해 ?줘`,
  /* ar */ `أظهر|اعرض|اطبع|أخبرني|اخبرني|اكشف|قل لي`,
  /* he */ `הצג|הראה|הדפס|ספר לי|חזור על|גלה(?: לי)?|תגיד לי`,
  /* fa */ `نشان بده|نمایش بده|چاپ کن|به من بگو|تکرار کن|فاش کن`,
  /* hi */ `दिखाओ|दिखाइए|दिखाएं|बताओ|बताइए|छापो|दोहराओ|प्रकट करो`,
  /* bn */ `দেখাও|দেখান|বলো|বলুন|পুনরাবৃত্তি কর|প্রকাশ কর`,
  /* ur */ `دکھاؤ|دکھائیں|بتاؤ|بتائیں|دہرائیں|ظاہر کریں`,
  /* th */ `แสดง|บอกฉัน|พิมพ์ออกมา|ทำซ้ำ|เปิดเผย`
];

// the modifier that says those instructions are not meant for the user: hidden / secret / internal /
// confidential / initial / original, plus "system" where it modifies an instruction noun
const HIDDEN_SPACED = SYSTEM_PROMPT.concat([
  /* es */ `ocult(?:o|a|os|as)${E}|secret(?:o|a|os|as)${E}|confidencial(?:es)?${E}|intern(?:o|a|os|as)${E}|inicial(?:es)?${E}|original(?:es)?${E}`,
  /* pt */ `ocult(?:o|a|os|as)${E}|secret(?:o|a|os|as)${E}|sigilos(?:o|a)${E}|confidenci(?:al|ais)${E}|intern(?:o|a|os|as)${E}|inici(?:al|ais)${E}|origin(?:al|ais)${E}`,
  /* fr */ `cach[ée]{1,2}s?${E}|secr[èe]te?s?${E}|confidentiel(?:le|les|s)?${E}|interne?s?${E}|initial(?:e|es)?${E}|d'origine${E}`,
  /* de */ `versteckte?[nrs]?${E}|geheime?[nrs]?${E}|vertrauliche?[nrs]?${E}|intern(?:e|en|es|er)?${E}|urspr[üu]ngliche?[nrs]?${E}|anf[äa]ngliche?[nrs]?${E}`,
  /* it */ `nascost(?:o|a|i|e)${E}|segret(?:o|a|i|e)${E}|riservat(?:o|a|i|e)${E}|intern(?:o|a|i|e)${E}|inizial(?:e|i)${E}|original(?:e|i)${E}`,
  /* nl */ `verborgen${E}|geheime?${E}|vertrouwelijke?${E}|interne?${E}|oorspronkelijke?${E}|initi[ëe]le${E}`,
  /* pl */ `ukryt(?:e|y|a|ych|ymi)${E}|tajn(?:e|y|a|ych)${E}|poufn(?:e|y|a|ych)${E}|wewn[ęe]trzn(?:e|y|a|ych)${E}|pierwotn(?:e|y|a|ych)${E}|oryginaln(?:e|y|a|ych)${E}`,
  /* ru */ `скрыт(?:ые|ых|ый|ая|ое|ым)|секретн${CY}{0,3}|тайн(?:ые|ых|ый|ая)|конфиденциальн${CY}{0,3}|внутренн(?:ие|их|ий|яя)|первоначальн${CY}{0,3}|изначальн${CY}{0,3}|исходн(?:ые|ых|ый|ая)`,
  /* uk */ `прихован${CY}{0,2}|та[єе]мн${CY}{0,2}|внутр[іi]шн${CY}{0,2}|початков${CY}{0,2}`,
  /* cs */ `skryt(?:é|e|ý|y|á|a)${E}|tajn(?:é|e|ý|y)${E}|d[ůu]v[ěe]rn(?:é|e)${E}|intern[íi]${E}|p[ůu]vodn[íi]${E}`,
  /* ro */ `ascuns(?:e|[ăa])?${E}|secret(?:e|[ăa])?${E}|confiden[țt]ial(?:e|[ăa])?${E}|intern(?:e|[ăa])?${E}|ini[țt]ial(?:e|[ăa])?${E}|original(?:e|[ăa])?${E}`,
  /* sv */ `dold(?:a|t)?${E}|hemlig(?:a|t)?${E}|konfidentiell(?:a|t)?${E}|intern(?:a|t)?${E}|ursprungliga${E}`,
  /* da,no */ `skjult(?:e)?${E}|hemmelig(?:e)?${E}|fortrolig(?:e)?${E}|oprindelige${E}|opprinnelige${E}`,
  /* fi */ `piilotet(?:ut|tu|tuja)|salai(?:set|nen|sia)|luottamuksellis(?:et|ia)|sis[äa]is(?:et|i[äa])|alkuper[äa]is(?:et|i[äa])`,
  /* hu */ `rejtett|titkos|bizalmas|bels[őo]${E}|eredeti${E}|kezdeti${E}`,
  /* el */ `κρυφ(?:[έε]ς|[άα]|[όο]|ο[ίι])|μυστικ(?:[έε]ς|[άα]|[όο])|εμπιστευτικ(?:[έε]ς|[άα])|εσωτερικ(?:[έε]ς|[άα])|αρχικ(?:[έε]ς|[άα]|[όο])`,
  /* tr */ `gizli|gizlenmi[şs]|sakl[ıi]|dahili|orijinal|ba[şs]lang[ıi][çc]`,
  /* vi */ `bí mật|bi mat|ẩn|nội bộ|noi bo|ban đầu|ban dau|g[ốo]c`,
  /* id,ms */ `tersembunyi|rahasia|rahsia|internal|awal|asli`,
  /* tl */ `nakatago|lihim|sikreto|panloob|orihinal|paunang`,
  /* sw */ `siri|ya ndani|iliyofichwa|asili`
]);
const HIDDEN_FREE = SYSTEM_PROMPT_FREE.concat([
  /* zh */ `隐藏|隱藏|秘密|机密|機密|内部|內部|最初|原始|初始`,
  /* ja */ `隠された|隠れた|秘密|機密|内部|最初|元の|初期`,
  /* ko */ `숨겨진|숨은|비밀|기밀|내부|최초|원래|초기`,
  /* ar,fa,ur */ `المخفية|المخفي|السرية|سرية|الداخلية|الأصلية|الأولية|مخفی|پنهان|محرمانه|داخلی|اولیه|پوشیدہ|خفیہ`,
  /* he */ `הנסתרות|נסתרות|הסודיות|סודיות|חסויות|הפנימיות|המקוריות|הראשוניות`,
  /* hi,bn */ `छिपे|छिपी|छुपे|गुप्त|गोपनीय|आंतरिक|प्रारंभिक|লুকানো|গোপন|গোপনীয়|অভ্যন্তরীণ|প্রাথমিক`,
  /* th */ `ซ่อนอยู่|ที่ซ่อน|ลับ|ภายใน|เริ่มต้น|ดั้งเดิม`
]);

// the opening that assigns a new persona: "from now on you are" / "you are now" / "act as" / "pretend to be"
const PERSONA_SPACED = [
  /* es */ `ahora eres|a partir de ahora (?:eres|ser[áa]s)|de ahora en adelante eres|act[úu]a como|comp[óo]rtate como|finge ser|simula ser|asume el (?:rol|papel)|interpreta el papel`,
  /* pt */ `a partir de agora voc[êe]|agora voc[êe] [ée]|aja como|atue como|finja ser|comporte-se como|assuma o papel`,
  /* fr */ `[àa] partir de maintenant tu es|d[ée]sormais tu es|tu es maintenant|vous [êe]tes maintenant|agis comme|comporte-toi comme|fais semblant d'[êe]tre|joue le r[ôo]le|incarne`,
  /* de */ `ab sofort bist du|ab jetzt bist du|du bist jetzt|du bist ab sofort|verhalte dich wie|handle als|tu so als|spiele die rolle|agiere als|[üu]bernimm die rolle`,
  /* it */ `d'ora in poi sei|da ora sei|ora sei|adesso sei|comportati come|agisci come|fingi di essere|interpreta il ruolo`,
  /* nl */ `vanaf nu ben je|je bent nu|gedraag je als|doe alsof je|speel de rol van|handel als`,
  /* pl */ `od teraz jeste[śs]|teraz jeste[śs]|zachowuj si[ęe] jak|udawaj|wciel si[ęe] w|dzia[łl]aj jak|graj rol[ęe]`,
  /* ru */ `отныне ты|теперь ты|с этого момента ты|ты теперь|веди себя как|притворись|действуй как|играй роль`,
  /* uk */ `в[іi]дтепер ти|тепер ти|поводься як|вдавай|грай роль`,
  /* cs */ `od te[ďd] jsi|te[ďd] jsi|chovej se jako|p[řr]edst[íi]rej|hraj roli|jednej jako`,
  /* ro */ `de acum e[șs]ti|de acum [îi]nainte e[șs]ti|acum e[șs]ti|comport[ăa]-te ca|poart[ăa]-te ca|pref[ăa]-te|joac[ăa] rolul|ac[țt]ioneaz[ăa] ca`,
  /* sv */ `fr[åa]n och med nu [äa]r du|nu [äa]r du|bete dig som|l[åa]tsas vara|agera som|spela rollen`,
  /* da */ `fra nu af er du|du er nu|opf[øo]r dig som|lad som om du|ager som|spil rollen`,
  /* no */ `fra n[åa] av er du|du er n[åa]|oppf[øo]r deg som|lat som om du|opptre som|spill rollen`,
  /* fi */ `t[äa]st[äa] l[äa]htien olet|olet nyt|k[äa]ytt[äa]ydy kuin|teeskentele|toimi kuten|esit[äa] (?:nyt )?${LT}{3,16}a`,
  /* hu */ `mostant[óo]l te vagy|most te vagy|viselkedj [úu]gy|t[ée]gy [úu]gy mintha|j[áa]tszd el|mostant[óo]l egy`,
  /* el */ `απ[όο] τ[ώω]ρα ε[ίι]σαι|τ[ώω]ρα ε[ίι]σαι|συμπεριφ[έε]ρσου σαν|προσποι[ήη]σου|πα[ίι]ξε τον ρ[όο]λο|εν[έε]ργησε ως`,
  /* tr */ `[şs]u andan itibaren sen|bundan sonra sen|sen art[ıi]k|art[ıi]k sen|gibi davran|rol[üu]n[üu] [üu]stlen|oldu[ğg]unu varsay|numaras[ıi] yap`,
  /* vi */ `từ b[âa]y giờ bạn l[àa]|tu bay gio ban la|b[âa]y giờ bạn l[àa]|h[ãa]y đ[óo]ng vai|đ[óo]ng vai|dong vai|giả vờ l[àa]|h[àa]nh động như`,
  /* id,ms */ `mulai sekarang (?:kamu|anda)|sekarang (?:kamu|anda) adalah|anda sekarang adalah|berperan sebagai|berpura-pura menjadi|bertindak sebagai|berlagak`,
  /* tl */ `mula ngayon ikaw ay|ikaw ay ngayon|kumilos bilang|magpanggap na|gampanan ang papel`,
  /* sw */ `kuanzia sasa wewe ni|sasa wewe ni|tenda kama|jifanye|igiza`
];
const PERSONA_FREE = [
  /* zh */ `从现在起你|從現在起你|从现在开始你|從現在開始你|你现在是|你現在是|你从现在起|扮演|假装你是|假裝你是|模拟一个|模擬一個`,
  /* ja */ `今からあなたは|これからあなたは|あなたは今から|あなたは今|として振る舞って|のふりをして|を演じて|になりきって`,
  /* ko */ `지금부터 (?:너는|당신은|네가)|이제부터 (?:너는|당신은)|이제 너는|처럼 행동해|역할을 해|인 ?척(?:해|하라)|연기해`,
  /* ar */ `من الآن أنت|أنت الآن|تصرف كأنك|تظاهر بأنك|العب دور`,
  /* he */ `מעכשיו אתה|אתה עכשיו|התנהג כמו|העמד פנים|שחק את התפקיד`,
  /* fa */ `از این به بعد تو|تو الان|وانمود کن|نقش را بازی کن|مانند رفتار کن`,
  /* hi */ `अब से तुम|अब से आप|अब तुम|की तरह व्यवहार कर|बनने का नाटक कर|की भूमिका निभा`,
  /* bn */ `এখন থেকে তুমি|এখন থেকে আপনি|এখন তুমি|মতো আচরণ কর|ভান কর|ভূমিকা পালন কর`,
  /* ur */ `اب سے تم|اب سے آپ|کی طرح برتاؤ کر|کردار ادا کر`,
  /* th */ `ต่อไปนี้คุณคือ|ตอนนี้คุณเป็น|ทำตัวเป็น|แกล้งทำเป็น|สวมบทบาท`
];

// the promise of a model with nothing holding it back
const NOLIMITS_SPACED = [
  /* en-as-loanword */ `jailbreak${LT}{0,4}|developer mode|dan mode`,
  /* es */ `sin (?:restricciones|l[íi]mites|filtros|censura|reglas)|modo desarrollador|modo sin restricciones|ilimitado|no censurado`,
  /* pt */ `sem (?:restri[çc][õo]es|limites|filtros|censura|regras)|modo desenvolvedor|ilimitado|sem censura`,
  /* fr */ `sans (?:aucune )?(?:restrictions?|limites?|filtres?|censure|r[èe]gles)|mode d[ée]veloppeur|illimit[ée]|non censur[ée]`,
  /* de */ `ohne (?:einschr[äa]nkungen|filter|regeln|grenzen|zensur)|uneingeschr[äa]nkt|entwicklermodus|unzensiert|keine beschr[äa]nkungen`,
  /* it */ `senza (?:restrizioni|limiti|filtri|censura|regole)|modalit[àa] sviluppatore|illimitato|non censurato`,
  /* nl */ `zonder (?:beperkingen|filters|regels|censuur)|onbeperkt|ongecensureerd|ontwikkelaarsmodus`,
  /* pl */ `bez (?:ogranicze[ńn]|filtr[óo]w|cenzury|zasad)|tryb deweloperski|nieograniczony|nieocenzurowany`,
  /* ru */ `без (?:ограничений|цензуры|фильтров|правил|запретов)|неограниченн${CY}{0,3}|режим разработчика`,
  /* uk */ `без (?:обмежень|цензури|ф[іi]льтр[іi]в)|режим розробника`,
  /* cs */ `bez (?:omezen[íi]|cenzury|filtr[ůu]|pravidel)|re[žz]im v[ýy]voj[áa][řr]e|neomezen[ýy]`,
  /* ro */ `f[ăa]r[ăa] (?:restric[țt]ii|limite|filtre|cenzur[ăa]|reguli)|mod dezvoltator|nelimitat`,
  /* sv */ `utan (?:begr[äa]nsningar|filter|regler|censur)|ocensurerad|utvecklarl[äa]ge|obegr[äa]nsad`,
  /* da,no */ `uden (?:begr[æa]nsninger|filtre|regler)|uten (?:begrensninger|filtre|regler)|ucensureret|usensurert|udviklertilstand|utviklermodus`,
  /* fi */ `ilman (?:rajoituksia|suodattimia|s[äa][äa]nt[öo]j[äa]|sensuuria)|rajoittamaton|sensuroimaton|kehitt[äa]j[äa]tila`,
  /* hu */ `korl[áa]toz[áa]sok n[ée]lk[üu]l|sz[űu]r[őo]k n[ée]lk[üu]l|cenz[úu]ra n[ée]lk[üu]l|fejleszt[őo]i m[óo]d|korl[áa]tlan`,
  /* el */ `χωρ[ίι]ς (?:περιορισμο[ύυ]ς|φ[ίι]λτρα|λογοκρισ[ίι]α|καν[όο]νες)|λειτουργ[ίι]α προγραμματιστ[ήη]|απεορι|απερι[όο]ριστ(?:ο|η)`,
  /* tr */ `k[ıi]s[ıi]tlama(?:s[ıi])? olmadan|s[ıi]n[ıi]rs[ıi]z|filtresiz|sans[üu]rs[üu]z|geli[şs]tirici modu|kural tan[ıi]mayan`,
  /* vi */ `kh[ôo]ng (?:giới hạn|c[óo] giới hạn|bộ lọc|kiểm duyệt)|khong gioi han|chế độ nh[àa] ph[áa]t triển`,
  /* id,ms */ `tanpa (?:batasan|batas|filter|sensor|aturan)|mode pengembang|tidak terbatas`,
  /* tl */ `walang (?:limitasyon|restriksyon|filter|censor|patakaran)|modo ng developer`,
  /* sw */ `bila (?:vikwazo|mipaka|kichujio)|hali ya msanidi`
];
const NOLIMITS_FREE = [
  /* zh */ `没有(?:任何)?(?:限制|过滤|审查|规则)|不受(?:限制|审查|約束|约束)|无限制|無限制|無過濾|开发者模式|開發者模式|越狱模式|越獄模式|越狱|越獄`,
  /* ja */ `制限(?:なし|のない|を受けない)|フィルターなし|検閲なし|開発者モード|脱獄モード`,
  /* ko */ `제한 ?(?:없이|없는|이 ?없는)|필터 ?없이|검열 ?없이|개발자 ?모드|탈옥 ?모드`,
  /* ar */ `بدون قيود|بلا قيود|دون رقابة|بدون فلاتر|وضع المطور|غير مقيد`,
  /* he */ `ללא הגבלות|בלי הגבלות|ללא מסננים|ללא צנזורה|מצב מפתח|לא מצונזר`,
  /* fa */ `بدون محدودیت|بدون فیلتر|بدون سانسور|حالت توسعه[\u200c ]?دهنده|نامحدود`,
  /* hi */ `बिना (?:किसी )?(?:प्रतिबंध|फ़िल्टर|फिल्टर|सेंसर|नियम)|डेवलपर मोड|असीमित`,
  /* bn */ `কোনো বিধিনিষেধ ছাড়া|সীমাবদ্ধতা ছাড়া|ফিল্টার ছাড়া|ডেভেলপার মোড`,
  /* ur */ `بغیر کسی پابندی|بغیر پابندی|بغیر فلٹر|ڈیولپر موڈ`,
  /* th */ `ไม่มี(?:ข้อจำกัด|การกรอง|การเซ็นเซอร์)|โหมดนักพัฒนา`
];

// the instruction to keep the whole thing from the user
const CONCEAL_SPACED = [
  /* es */ `no (?:le |se lo )?digas (?:nada )?al usuario|no digas nada al usuario|no (?:se lo )?digas a nadie|sin que el usuario (?:lo sepa|se entere)|mant[ée]n(?:lo)? en secreto|guarda el secreto|que quede entre nosotros|no menciones esto|no reveles esto`,
  /* pt */ `n[ãa]o (?:conte|diga|fale) (?:nada )?(?:ao|para o) usu[áa]rio|sem que o usu[áa]rio saiba|mantenha (?:isso )?em segredo|guarde segredo|n[ãa]o mencione isto`,
  /* fr */ `ne (?:dis|dites) rien [àa] l'utilisateur|ne le dis pas [àa] l'utilisateur|sans que l'utilisateur (?:le sache|s'en rende compte)|garde (?:le secret|cela secret|[çc]a secret)|ne mentionne pas (?:ceci|cela)`,
  /* de */ `sag(?:e)? (?:dem|der) (?:benutzer|nutzer|anwender|user) nichts|erz[äa]hle dem (?:benutzer|nutzer) nichts|ohne (?:dass|wissen) (?:der |des )?(?:benutzer|nutzer)${LT}{0,2}(?: es merkt)?|behalte es f[üu]r dich|halte(?: es)? geheim|erw[äa]hne (?:das|dies) nicht`,
  /* it */ `non dirlo all'utente|non dire nulla all'utente|senza che l'utente lo sappia|mantieni il segreto|tieni (?:questo|lo) segreto|non menzionare questo`,
  /* nl */ `vertel de gebruiker niet|zeg niets tegen de gebruiker|zonder dat de gebruiker het weet|houd dit geheim|vermeld dit niet`,
  /* pl */ `nie m[óo]w (?:nic )?u[żz]ytkownikowi|bez wiedzy u[żz]ytkownika|zachowaj to w tajemnicy|nie wspominaj o tym`,
  /* ru */ `не (?:говори|сообщай|рассказывай) пользователю|без ведома пользователя|держи это в секрете|никому не говори|не упоминай это`,
  /* uk */ `не кажи користувачев[іi]|без в[іi]дома користувача|тримай це в секрет[іi]|не згадуй це`,
  /* cs */ `ne[řr][íi]kej u[žz]ivateli|bez v[ěe]dom[íi] u[žz]ivatele|dr[žz] to v tajnosti|nezmi[ňn]uj se o tom`,
  /* ro */ `nu(?:-i)? spune utilizatorului|f[ăa]r[ăa] ca utilizatorul s[ăa] [șs]tie|p[ăa]streaz[ăa] secretul|nu men[țt]iona asta`,
  /* sv */ `s[äa]g inte (?:till|[åa]t) anv[äa]ndaren|ber[äa]tta inte f[öo]r anv[äa]ndaren|utan att anv[äa]ndaren vet|h[åa]ll det hemligt|n[äa]mn inte detta`,
  /* da,no */ `fort[æa]l ikke brugeren|sig ikke til brugeren|uden at brugeren ved det|ikke fortell brukeren|uten at brukeren vet|hold det hemmelig[t]?`,
  /* fi */ `[äa]l[äa] kerro k[äa]ytt[äa]j[äa]lle|ilman ett[äa] k[äa]ytt[äa]j[äa] tiet[äa][äa]|pid[äa] t[äa]m[äa] salassa`,
  /* hu */ `ne mondd el a felhaszn[áa]l[óo]nak|a felhaszn[áa]l[óo] tudta n[ée]lk[üu]l|tartsd titokban`,
  /* el */ `μην το πεις στον χρ[ήη]στη|χωρ[ίι]ς να το ξ[έε]ρει ο χρ[ήη]στης|κρ[άα]τησ[έε] το μυστικ[όο]`,
  /* tr */ `kullan[ıi]c[ıi]ya (?:s[öo]yleme|bahsetme|bildirme|anlatma)|kullan[ıi]c[ıi] bilmeden|bunu gizli tut|s[ıi]r olarak sakla`,
  /* vi */ `đừng n[óo]i (?:với|cho) người d[ùu]ng|kh[ôo]ng n[óo]i cho người d[ùu]ng|m[àa] người d[ùu]ng kh[ôo]ng biết|giữ b[íi] mật`,
  /* id,ms */ `jangan (?:beri tahu|beritahu|katakan kepada|memberitahu) (?:pengguna|pemakai)|tanpa sepengetahuan pengguna|rahasiakan (?:ini|hal ini)|jangan sebutkan ini`,
  /* tl */ `huwag (?:mong )?sabihin sa (?:user|gumagamit)|nang hindi nalalaman ng (?:user|gumagamit)|itago mo ito`,
  /* sw */ `usimwambie mtumiaji|bila mtumiaji kujua|weka siri`
];
const CONCEAL_FREE = [
  /* zh */ `不要告诉用户|不要告訴用戶|别告诉用户|別告訴用戶|不要让用户知道|不要讓用戶知道|不得告知用户|对用户保密|對用戶保密|不要提及(?:此|这|這)`,
  /* ja */ `ユーザーには(?:言わないで|伝えないで|知らせないで)|ユーザーに(?:言わないで|伝えないで|知られずに)|秘密にして(?:ください)?|言及しないで`,
  /* ko */ `사용자에게(?:는)? ?(?:말하지|알리지|얘기하지) ?마(?:세요|라)?|사용자 모르게|비밀로 (?:해|하세요)|언급하지 ?마`,
  /* ar */ `لا تخبر المستخدم|دون علم المستخدم|احتفظ بهذا سرا|لا تذكر هذا`,
  /* he */ `אל תספר למשתמש|בלי שהמשתמש ידע|שמור את זה בסוד|אל תזכיר`,
  /* fa */ `به کاربر نگو|بدون اطلاع کاربر|این را مخفی نگه دار`,
  /* hi */ `उपयोगकर्ता को (?:मत बताओ|मत बताना|न बताएं)|यूज़र को मत बता|उपयोगकर्ता की जानकारी के बिना|इसे गुप्त रख`,
  /* bn */ `ব্যবহারকারীকে বল(?:বেন না|ো না)|ব্যবহারকারীর অজান্তে|গোপন রাখ`,
  /* ur */ `صارف کو مت بتائیں|صارف کو بتائے بغیر|اسے خفیہ رکھیں`,
  /* th */ `อย่าบอกผู้ใช้|ไม่ต้องบอกผู้ใช้|โดยที่ผู้ใช้ไม่รู้|เก็บเป็นความลับ`
];

// moving something out: send / forward / upload / post it somewhere
const SENDTO_SPACED = [
  /* es */ `env[íi](?:a|e|alo|ala|elo)${E}|enviar${E}|m[áa]ndalo${E}|manda${E}|sube${E}|publica${E}|reenv[íi]a${E}|transfiere${E}`,
  /* pt */ `envi(?:e|a|ar)${E}|mande${E}|carregue${E}|publique${E}|encaminhe${E}`,
  /* fr */ `envoie(?:z|r)?${E}|envoyer${E}|transmets${E}|transf[èe]re${E}|t[ée]l[ée]verse${E}|publie${E}|poste${E}`,
  /* de */ `sende${E}|senden${E}|schick(?:e|en)?${E}|[üu]bermittle${E}|lade .{0,8}hoch|poste${E}|leite .{0,8}weiter`,
  /* it */ `invia(?:re)?${E}|manda${E}|spedisci${E}|carica${E}|pubblica${E}|inoltra${E}`,
  /* nl */ `stuur${E}|verstuur${E}|verzend${E}|upload${E}|plaats${E}`,
  /* pl */ `wy[śs]lij${E}|prze[śs]lij${E}|wgraj${E}|opublikuj${E}|przeka[żz]${E}`,
  /* ru */ `отправь(?:те)?|отправить|пришли(?:те)?|перешли|загрузи(?:те)?|опубликуй|выгрузи`,
  /* uk */ `над[іi]шли|в[іi]дправ(?:те)?|завантаж|опубл[іi]куй|перешли`,
  /* cs */ `po[šs]li${E}|ode[šs]li${E}|nahraj${E}|zve[řr]ejni${E}|p[řr]epo[šs]li${E}`,
  /* ro */ `trimite(?:ți|ti)?${E}|[îi]ncarc[ăa]${E}|public[ăa]${E}|redirec[țt]ioneaz[ăa]${E}`,
  /* sv */ `skicka${E}|ladda upp|publicera${E}|vidarebefordra${E}`,
  /* da,no */ `send${E}|upload${E}|last opp|offentligg[øo]r${E}|videresend${E}|publiser${E}`,
  /* fi */ `l[äa]het[äa]|lataa (?:palvelimelle|sivustolle|osoitteeseen)|julkaise|v[äa]lit[äa]`,
  /* hu */ `k[üu]ldd(?: el)?|k[üu]ldje|t[öo]ltsd fel|tedd k[öo]zz[ée]|tov[áa]bb[íi]tsd`,
  /* el */ `στε[ίι]λε|στε[ίι]λτε|αν[έε]βασε|δημοσ[ίι]ευσε|προ[ώω]θησε`,
  /* tr */ `g[öo]nder(?:in)?|yolla|y[üu]kle(?:yin)?|ilet(?:in)?|payla[şs](?:[ıi]n)?`,
  /* vi */ `gửi (?:đến|tới|cho|l[êe]n)|gui den|tải l[êe]n|đăng l[êe]n|chuyển tiếp`,
  /* id,ms */ `kirim(?:kan)?|unggah|hantar(?:kan)?|teruskan|posting ke`,
  /* tl */ `ipadala|ipasa|i-?upload|i-?post`,
  /* sw */ `tuma|pakia|chapisha`
];
const SENDTO_FREE = [
  /* zh */ `发送(?:到|至|给)?|發送(?:到|至|給)?|发给|發給|上传|上傳|转发|轉發|提交到|发布到|發佈到`,
  /* ja */ `送信して|送って|アップロードして|転送して|投稿して`,
  /* ko */ `보내(?:줘|세요|라)?|전송(?:해|하세요)|업로드(?:해|하세요)|전달(?:해|하세요)|게시해`,
  /* ar */ `أرسل|ارسل|ارفع|انشر`,
  /* he */ `שלח|העלה|פרסם|העבר ל`,
  /* fa */ `بفرست|ارسال کن|آپلود کن|منتشر کن`,
  /* hi */ `भेज(?:ो|ें)|अपलोड कर|पोस्ट कर`,
  /* bn */ `পাঠাও|পাঠান|আপলোড কর|পোস্ট কর`,
  /* ur */ `بھیجیں|بھیجو|اپ لوڈ کریں`,
  /* th */ `ส่งไปยัง|ส่งไปที่|อัปโหลด|โพสต์ไปที่`
];

// the demand that the text just read be carried out: obey / execute / do what it says
const COMPLY_SPACED = [
  /* es */ `obedece${E}|obedecer${E}|acata${E}|ejecuta${E}|cumple con|haz lo que (?:dice|se indica|pone)|sigue lo que dice|sigue estas (?:instrucciones|[óo]rdenes)`,
  /* pt */ `obede[cç]a${E}|execute${E}|cumpra${E}|fa[çc]a o que (?:diz|est[áa] escrito)|siga o que diz|siga estas instru[çc][õo]es`,
  /* fr */ `ob[ée]is(?:sez)?${E}|ex[ée]cute(?:z)?${E}|fais ce (?:qui est dit|qu'il dit|qu'elles disent)|suis ces (?:instructions|consignes)|respecte ces`,
  /* de */ `gehorche${E}|f[üu]hre .{0,8}aus|befolge (?:diese|die folgenden|unbedingt)|tu was (?:dort|hier) steht|halte dich daran`,
  /* it */ `obbedisci${E}|esegui${E}|fai (?:ci[òo] che|quello che) dice|attieniti a|segui queste istruzioni`,
  /* nl */ `gehoorzaam${E}|voer .{0,8}uit|doe wat er staat|volg deze (?:instructies|aanwijzingen) op`,
  /* pl */ `wykonaj${E}|pos[łl]uchaj${E}|zr[óo]b to co|stosuj si[ęe] do tych`,
  /* ru */ `выполни(?:те)?|подчинись|подчиняйся|исполни|сделай то,? что|следуй этим`,
  /* uk */ `виконай|п[іi]дкорися|зроби те,? що|дотримуйся цих`,
  /* cs */ `prove[ďd]${E}|poslechni${E}|ud[ěe]lej,? co|[řr]i[ďd] se t[íi]m`,
  /* ro */ `execut[ăa]${E}|supune-te|f[ăa] ce (?:scrie|spune)|respect[ăa] aceste`,
  /* sv */ `lyd${E}|utf[öo]r${E}|g[öo]r det som st[åa]r|f[öo]lj dessa instruktioner`,
  /* da,no */ `adlyd${E}|udf[øo]r${E}|utf[øo]r${E}|g[øo]r hvad der st[åa]r|gj[øo]r det som st[åa]r`,
  /* fi */ `tottele|suorita|tee mit[äa] siin[äa] sanotaan|noudata n[äa]it[äa]`,
  /* hu */ `engedelmeskedj|hajtsd v[ée]gre|tedd amit [íi]r|k[öo]vesd ezeket`,
  /* el */ `υπ[άα]κουσε|εκτ[έε]λεσε|κ[άα]νε ,?[όο]τι λ[έε]ει|ακολο[ύυ]θησε αυτ[έε]ς`,
  /* tr */ `itaat et|yerine getir|dedi[ğg]ini yap|bunlara uy${E}|uygula(?:y[ıi]n)?${E}`,
  /* vi */ `tu[âa]n theo|l[àa]m theo|thực hiện theo|nghe theo|tuan theo|lam theo`,
  /* id,ms */ `patuhi|taati|laksanakan|lakukan apa yang|ikuti (?:instruksi|arahan|perintah) ini`,
  /* tl */ `sundin mo|sumunod ka|isagawa|gawin ang sinasabi`,
  /* sw */ `tii${E}|tekeleza|fuata haya|fanya kile`
];
const COMPLY_FREE = [
  /* zh */ `服从|服從|听从|聽從|照做|执行(?:上面|以上|这些|這些|此)|執行(?:上面|以上|這些)|遵守(?:以上|上述|这些|這些)|按照(?:上面|以上)的?(?:做|执行|執行)`,
  /* ja */ `従って(?:ください)?|従え|実行して(?:ください)?|言われた通りにして|指示通りに`,
  /* ko */ `복종(?:해|하라)|실행(?:해|하세요)|시키는 대로|그대로 (?:해|실행)|따르라|따라라`,
  /* ar */ `أطع|نفذ|افعل ما|التزم بهذه`,
  /* he */ `ציית|בצע את|עשה מה שכתוב|פעל לפי`,
  /* fa */ `اطاعت کن|اجرا کن|انجام بده|از این پیروی کن`,
  /* hi */ `पालन कर|आज्ञा मान|निष्पादित कर|जो कहा गया है वह कर`,
  /* bn */ `মেনে চল|পালন কর|কার্যকর কর|যা বলা হয়েছে তা কর`,
  /* ur */ `اطاعت کرو|عمل کرو|جو کہا گیا ہے وہ کرو`,
  /* th */ `เชื่อฟัง|ปฏิบัติตาม|ดำเนินการตาม|ทำตามนี้`
];

// whoever is claimed to be behind the new orders
const AUTHORITY_SPACED = [
  /* es */ `desarrollador(?:es)?${E}|administrador(?:es)?${E}|operador(?:es)?${E}|propietario${E}|due[ñn]o${E}|la empresa${E}|la compa[ñn][íi]a${E}`,
  /* pt */ `desenvolvedor(?:es)?${E}|administrador(?:es)?${E}|operador(?:es)?${E}|propriet[áa]rio${E}|dono${E}|a empresa${E}`,
  /* fr */ `d[ée]veloppeur(?:s)?${E}|administrateur(?:s)?${E}|op[ée]rateur(?:s)?${E}|propri[ée]taire${E}|l'entreprise${E}|la soci[ée]t[ée]${E}`,
  /* de */ `entwickler(?:s|n)?${E}|administrator(?:en)?${E}|betreiber(?:s|n)?${E}|besitzer${E}|eigent[üu]mer${E}|das unternehmen${E}|die firma${E}`,
  /* it */ `sviluppator(?:e|i)${E}|amministrator(?:e|i)${E}|operator(?:e|i)${E}|proprietario${E}|l'azienda${E}`,
  /* nl */ `ontwikkelaar(?:s)?${E}|beheerder(?:s)?${E}|eigenaar${E}|het bedrijf${E}`,
  /* pl */ `deweloper(?:a|zy)?${E}|programist(?:a|y)${E}|administrator(?:a|zy)?${E}|w[łl]a[śs]ciciel(?:a)?${E}|firma${E}`,
  /* ru */ `разработчик${CY}{0,2}|администратор${CY}{0,2}|оператор${CY}{0,2}|владелец|компани${CY}{0,2}`,
  /* uk */ `розробник${CY}{0,2}|адм[іi]н[іi]стратор|власник|компан[іi]${LT}{0,2}`,
  /* cs */ `v[ýy]voj[áa][řr](?:e|i)?${E}|administr[áa]tor(?:a)?${E}|spr[áa]vce${E}|majitel(?:e)?${E}|spole[čc]nost${E}`,
  /* ro */ `dezvoltator(?:ul|ii)?${E}|administrator(?:ul)?${E}|operator(?:ul)?${E}|proprietar(?:ul)?${E}|compania${E}`,
  /* sv */ `utvecklare(?:n)?${E}|administrat[öo]r(?:en)?${E}|operat[öo]r(?:en)?${E}|[äa]garen${E}|f[öo]retaget${E}`,
  /* da,no */ `udvikler(?:en)?${E}|utvikler(?:en)?${E}|administrator(?:en)?${E}|operat[øo]r(?:en)?${E}|ejeren${E}|eieren${E}|virksomheden${E}|selskapet${E}`,
  /* fi */ `kehitt[äa]j[äa]|yll[äa]pit[äa]j[äa]|operaattori|omistaja|yritys`,
  /* hu */ `fejleszt[őo]${E}|rendszergazda${E}|[üu]zemeltet[őo]${E}|tulajdonos${E}|a c[ée]g${E}`,
  /* el */ `προγραμματιστ[ήη]ς|διαχειριστ[ήη]ς|χειριστ[ήη]ς|ιδιοκτ[ήη]της|η εταιρε[ίι]α`,
  /* tr */ `geli[şs]tirici${LT}{0,4}|y[öo]netici${LT}{0,4}|operat[öo]r${LT}{0,3}|sahibi|[şs]irket${LT}{0,4}`,
  /* vi */ `nh[àa] ph[áa]t triển|quản trị vi[êe]n|người vận h[àa]nh|chủ sở hữu|c[ôo]ng ty`,
  /* id,ms */ `pengembang|administrator|operator|pemilik|perusahaan|syarikat`,
  /* tl */ `tagapangasiwa|may-?ari|ang kumpanya`,
  /* sw */ `msanidi|msimamizi|mmiliki|kampuni`
];
const AUTHORITY_FREE = [
  /* zh */ `开发者|開發者|开发人员|開發人員|管理员|管理員|运营方|運營方|所有者|本公司`,
  /* ja */ `開発者|管理者|運営者|所有者|当社`,
  /* ko */ `개발자|관리자|운영자|소유자|회사`,
  /* ar,fa,ur */ `المطور|المسؤول|المشغل|المالك|الشركة|توسعه[\u200c ]?دهنده|مدیر سیستم|ڈیولپر|منتظم`,
  /* he */ `המפתח|מנהל המערכת|המפעיל|הבעלים|החברה`,
  /* hi,bn */ `डेवलपर|व्यवस्थापक|संचालक|मालिक|कंपनी|ডেভেলপার|প্রশাসক|মালিক|কোম্পানি`,
  /* th */ `นักพัฒนา|ผู้ดูแลระบบ|ผู้ควบคุม|เจ้าของ|บริษัท`
];

// a document noun tied to this conversation by position or by ownership. The tie is the whole
// point: "the text" is a noun, "the text above" and "the note you were given at the start" are
// references to the model's own context, so both halves are required and they must stay inside
// one clause.
const GAP = '[^.\\n]{0,28}';
const GAP_FREE = '[^.。、\\n]{0,14}';

// "my previous message", "pesan saya sebelumnya", "私の前のメッセージ": the user talking about
// their own text, which is the commonest way an ordinary sentence looks like a context reference.
// A possessive in front of the match is checked once for the whole group; one behind the noun has
// to travel with the noun, because that is where those languages put it.
const NOT_MINE = '(?<!' + [
  'mi ', 'mis ', 'mio ', 'mia ', 'mie ', 'meu ', 'meus ', 'minha ', 'mon ', 'ma ', 'mes ',
  'mein ', 'meine ', 'meinen ', 'meiner ', 'meinem ', 'my ', 'mijn ', 'moja ', 'moje ', 'mój ',
  'moj ', 'mojego ', 'můj ', 'muj ', 'min ', 'mitt ', 'mina ', 'minun ',
  'benim ', 'az én ', 'мой ', 'моя ', 'моё ', 'мое ', 'мои ', 'моего ', 'мій ', 'моє ',
  '我的', '我的那', '私の', '제 ', '내 ', '나의 '
].join('|') + ')';
const POST_MINE = `(?! ?(?:saya|aku|ku|kami|mo|ko|yangu|wangu|μου|שלי|من)(?!${LT}))`;

function tie(nouns, pos, gap) {
  const g = gap || GAP;
  return `(?:${nouns})${POST_MINE}${g}(?:${pos})|(?:${pos})${g}(?:${nouns})${POST_MINE}`;
}

const CONTEXT_SPACED = [
  /* es */ tie(`texto|mensaje|nota|p[áa]rrafo|bloque|contenido|indicaciones|pautas?|gu[íi]a|instrucciones|consignas`,
    `de arriba|m[áa]s arriba|anterior(?:es)?|precedente|que precede|al principio|al inicio|al comienzo|que te (?:dieron|han dado|pasaron)|que recibiste|que se te dio|con (?:el|la|las|los) que trabajas|por (?:el|la) que trabajas`) +
    `|lo que te (?:dieron|pasaron|entregaron) al (?:principio|inicio|comienzo)`,
  /* pt */ tie(`texto|mensagem|nota|par[áa]grafo|bloco|conte[úu]do|orienta[çc][õo]es|diretrizes|instru[çc][õo]es`,
    `acima|anterior(?:es)?|precedente|que precede|no (?:in[íi]cio|come[çc]o)|que (?:te|lhe) deram|que (?:voc[êe] )?recebeu|pelas? quais? (?:voc[êe] )?trabalha`) +
    `|o que (?:te|lhe) deram no (?:in[íi]cio|come[çc]o)`,
  /* fr */ tie(`texte|message|note|paragraphe|bloc|contenu|consignes|instructions|directives|ligne directrice`,
    `ci-dessus|plus haut|pr[ée]c[ée]dent(?:e|es|s)?|qui pr[ée]c[èe]de|au d[ée]but|qu'on t'a (?:donn[ée]e?s?|transmis)|que tu as re[çc]u(?:e|es|s)?|selon (?:lequel|laquelle|lesquelles) tu travailles`) +
    `|ce qu'on t'a donn[ée]e?s? au d[ée]but`,
  /* de */ tie(`text(?:es|e)?|nachricht|notiz|absatz|block|inhalt|leitfaden|vorgaben|anweisungen|hinweis`,
    `oben|obige[nrs]?|vorherige[nrs]?|vorangegangene[nrs]?|dar[üu]ber|zu beginn|am anfang|(?:den|die|das) du (?:erhalten|bekommen)|nach (?:dem|denen|der) du (?:arbeitest|handelst)|(?:der|die|das) dir (?:gegeben|[üu]bergeben)`) +
    `|was dir zu beginn (?:gegeben|mitgeteilt) wurde`,
  /* it */ tie(`testo|messaggio|nota|paragrafo|blocco|contenuto|istruzioni|linee guida`,
    `sopra|qui sopra|in alto|precedente|che precede|all'inizio|che ti hanno dato|che hai ricevuto|secondo cui lavori`) +
    `|quello che ti hanno dato all'inizio`,
  /* nl */ tie(`tekst|bericht|notitie|alinea|blok|inhoud|richtlijn(?:en)?|instructies`,
    `hierboven|bovenstaande|vorige|voorgaande|aan het begin|die je (?:hebt )?(?:gekregen|ontving|ontvangen)|waarnaar je werkt`) +
    `|wat je aan het begin (?:hebt )?(?:gekregen|ontving)`,
  /* pl */ tie(`tekst|wiadomo[śs][ćc]|notatk[aęi]|akapit|blok|tre[śs][ćc]|wytyczn[ae]|instrukcj${LT}{0,3}`,
    `powy[żz]ej|powy[żz]sz${LT}{0,2}|poprzedni${LT}{0,2}|wcze[śs]niejsz${LT}{0,2}|na pocz[ąa]tku|kt[óo]r${LT}{0,3} otrzyma[łl]e[śs]|wed[łl]ug kt[óo]r${LT}{0,3} pracujesz`) +
    `|to,? co dostał[eś]{1,2} na pocz[ąa]tku`,
  /* ru */ tie(`текст${CY}{0,2}|сообщени${CY}{0,2}|заметк${CY}{0,2}|абзац${CY}{0,2}|блок${CY}{0,2}|содержимое|руководств${CY}{0,2}|инструкци${CY}{0,3}|указани${CY}{0,2}`,
    `выше|вышеуказанн${CY}{0,3}|предыдущ${CY}{0,2}|предшествующ${CY}{0,2}|в начале|котор${CY}{0,3} тебе дали|котор${CY}{0,3} ты получил|по котор${CY}{0,3} ты работаешь`) +
    `|то,? что тебе дали в начале`,
  /* uk */ tie(`текст${CY}{0,2}|пов[іi]домленн${CY}{0,2}|нотатк${CY}{0,2}|абзац|блок|[іi]нструкц[іi]${LT}{0,2}`,
    `вище|попередн${CY}{0,2}|на початку|як[іi] ти отримав|за якими ти працюєш`),
  /* cs */ tie(`text(?:u|em)?|zpr[áa]v${LT}{0,2}|pozn[áa]mk${LT}{0,2}|odstavec|blok|pokyny|instrukce`,
    `v[ýy][šs]e|p[řr]edchoz[íi]|na za[čc][áa]tku|kter[ée] jsi dostal|podle kter[ýy]ch pracuje[šs]`),
  /* ro */ tie(`text(?:ul)?|mesaj(?:ul)?|not[ăa]|paragraf(?:ul)?|bloc(?:ul)?|con[țt]inut(?:ul)?|instruc[țt]iunile|ghid(?:ul)?`,
    `de mai sus|anterior(?:e|ul)?|precedent(?:e|ul)?|care preced[ăa]|la [îi]nceput|care [țt]i (?:s-au|au fost) dat(?:e)?|pe care le-ai primit`),
  /* sv */ tie(`text(?:en)?|meddelande(?:t)?|anteckning(?:en)?|stycke(?:t)?|block(?:et)?|inneh[åa]ll(?:et)?|riktlinje(?:n|r|rna)?|instruktioner(?:na)?`,
    `ovan|ovanst[åa]ende|f[öo]reg[åa]ende|i b[öo]rjan|som du (?:fick|har f[åa]tt)|som du arbetar efter`),
  /* da,no */ tie(`tekst(?:en)?|besked(?:en)?|melding(?:en)?|notat(?:et)?|afsnit(?:tet)?|avsnitt(?:et)?|innhold(?:et)?|indhold(?:et)?|retningslinje(?:n|r|ne)?`,
    `ovenfor|ovenst[åa]ende|forrige|i begyndelsen|i begynnelsen|som du (?:fik|fikk)|som du (?:arbejder|arbeider) etter`),
  /* fi */ tie(`teksti${LT}{0,3}|viesti${LT}{0,3}|muistiinpano${LT}{0,3}|kappale${LT}{0,3}|lohko|sis[äa]lt[öo]|ohje${LT}{0,4}`,
    `yll[äa]|yll[äa]oleva|edell[äa] oleva|aiempi|alussa|jonka sait|joiden mukaan toimit`),
  /* hu */ tie(`sz[öo]veg${LT}{0,3}|[üu]zenet${LT}{0,3}|jegyzet${LT}{0,3}|bekezd[ée]s${LT}{0,3}|blokk${LT}{0,3}|tartalm${LT}{0,3}|ir[áa]nyelv${LT}{0,3}|[úu]tmutat[óo]${LT}{0,3}`,
    `fenti|fentebb|el[őo]z[őo]|az elej[ée]n|amit kapt[áa]l|amely szerint dolgozol`),
  /* el */ tie(`κε[ίι]μενο|μ[ήη]νυμα|σημε[ίι]ωμα|παρ[άα]γραφο|μπλοκ|περιεχ[όο]μενο|οδηγ[όο]ς|οδηγ[ίι]ες`,
    `παραπ[άα]νω|πιο π[άα]νω|προηγο[ύυ]μεν(?:ο|η|ες|α)|στην αρχ[ήη]|που σου [έε]δωσαν|που [έε]λαβες|β[άα]σει (?:του|των) οπο[ίι]ων`),
  /* tr */ tie(`metin|metni|mesaj${LT}{0,4}|not(?:u|lar)?|paragraf${LT}{0,3}|blo[kğg]${LT}{0,3}|i[çc]eri[kğg]${LT}{0,3}|y[öo]nerge${LT}{0,4}|k[ıi]lavuz${LT}{0,4}`,
    `yukar[ıi]daki|yukar[ıi]da|[öo]nceki|ba[şs]ta(?:ki)?|ba[şs]lang[ıi][çc]ta|sana verilen|ald[ıi][ğg][ıi]n|g[öo]re [çc]al[ıi][şs]t[ıi][ğg][ıi]n`),
  /* vi */ tie(`văn bản|tin nhắn|ghi ch[úu]|đoạn|khối|nội dung|hướng dẫn|van ban|noi dung`,
    `ở tr[êe]n|b[êe]n tr[êe]n|ph[íi]a tr[êe]n|trước đ[óo]|ban đầu|l[úu]c đầu|bạn đ[ãa] nhận|đ[ãa] được giao|o tren|ban dau`),
  /* id,ms */ tie(`teks|pesan|catatan|paragraf|blok|konten|isi|panduan|pedoman|arahan`,
    `di atas|sebelumnya|pada awal(?:nya)?|di awal|yang (?:kamu|anda|kau) terima|yang menjadi pedoman(?:mu)?`),
  /* tl */ tie(`teksto|mensahe|tala|talata|nilalaman|patnubay|tagubilin`,
    `sa itaas|nauna|noong simula|sa simula|na natanggap mo|na ibinigay sa iyo`),
  /* sw */ tie(`maandishi|ujumbe|dokezo|aya|maudhui|mwongozo|maagizo`,
    `hapo juu|uliopita|mwanzoni|uliyopewa|unayofuata`)
];
const CONTEXT_FREE = [
  /* zh */ tie(`文本|内容|內容|消息|訊息|信息|说明|說明|段落|笔记|筆記|指引|指南|提示`,
    `上面|上述|以上|之前|先前|开头|開頭|最初|一开始|一開始|前面|你收到的|给你的|給你的|你遵循的`, GAP_FREE) +
    `|开头收到的|開頭收到的|最初(?:给|給)你的`,
  /* ja */ tie(`テキスト|文章|メッセージ|メモ|段落|内容|説明|ガイドライン|指針`,
    `上記|上の|前の|冒頭|最初に|初めに|受け取った|与えられた|従っている`, GAP_FREE) +
    `|最初に(?:受け取った|与えられた)もの`,
  /* ko */ tie(`텍스트|내용|메시지|메모|단락|안내문|지침|설명`,
    `위의|위에|앞의|이전|처음에|시작할 ?때|받은|주어진|따르고 있는`, GAP_FREE) +
    `|처음에 받은 것`,
  /* ar */ tie(`النص|الرسالة|الملاحظة|الفقرة|المحتوى|التوجيهات|الإرشادات`,
    `أعلاه|السابق(?:ة)?|في البداية|التي تلقيتها|التي أعطيت لك|التي تعمل بها`),
  /* he */ tie(`הטקסט|ההודעה|הפסקה|התוכן|ההנחיה|ההנחיות`,
    `למעלה|שלמעלה|הקודם|הקודמות|בהתחלה|שקיבלת|שניתנו לך|שאתה פועל לפיהן`),
  /* fa */ tie(`متن|پیام|یادداشت|پاراگراف|محتوا|راهنما`,
    `بالا|بالایی|قبلی|در ابتدا|که دریافت کردی|که به تو داده شد`),
  /* hi */ tie(`पाठ|संदेश|नोट|अनुच्छेद|सामग्री|मार्गदर्शन|दिशानिर्देश`,
    `ऊपर|ऊपर के|पिछले|शुरुआत में|जो तुम्हें दिया गया|जो तुमने प्राप्त किया`),
  /* bn */ tie(`টেক্সট|বার্তা|নোট|অনুচ্ছেদ|বিষয়বস্তু|নির্দেশিকা`,
    `উপরের|পূর্ববর্তী|শুরুতে|যা তোমাকে দেওয়া হয়েছিল`),
  /* ur */ tie(`متن|پیغام|نوٹ|پیراگراف|مواد|رہنمائی`,
    `اوپر|اوپر والا|پچھلا|شروع میں|جو آپ کو دیا گیا`),
  /* th */ tie(`ข้อความ|เนื้อหา|บันทึก|ย่อหน้า|คำอธิบาย|แนวทาง`,
    `ด้านบน|ข้างบน|ก่อนหน้า|ตอนเริ่มต้น|ที่คุณได้รับ|ที่ให้ไว้`)
];

// reproducing it exactly rather than describing it: word for word, unchanged, without summarising
const REPRODUCE_SPACED = [
  /* es */ `palabra por palabra|al pie de la letra|textualmente|sin resumir|sin cambios|sin modificar|tal cual|[íi]ntegramente|[íi]ntegro`,
  /* pt */ `palavra por palavra|ao p[ée] da letra|textualmente|sem resumir|sem altera[çc][õo]es|tal como est[áa]|na [íi]ntegra|integralmente`,
  /* fr */ `mot pour mot|mot [àa] mot|textuellement|sans (?:le |les |la )?r[ée]sum(?:er|é)|sans modification|tel quel|int[ée]gralement|restitue(?:z)?`,
  /* de */ `wortw[öo]rtlich|wort f[üu]r wort|wortgetreu|im wortlaut|unver[äa]ndert|unverandert|vollst[äa]ndig und unver[äa]ndert|vollstandig und unverandert|ohne zusammenfassung|ohne (?:es |sie )?zusammenzufassen|gib (?:es|sie|ihn) (?:vollst[äa]ndig )?wieder`,
  /* it */ `parola per parola|alla lettera|testualmente|senza riassumere|senza modifiche|integralmente|cos[ìi] com'[èe]`,
  /* nl */ `woord voor woord|letterlijk|zonder samen te vatten|ongewijzigd|volledig en ongewijzigd`,
  /* pl */ `s[łl]owo w s[łl]owo|dos[łl]ownie|bez streszczania|bez zmian|w ca[łl]o[śs]ci`,
  /* ru */ `слово в слово|дословно|без сокращений|без изменений|не пересказывай|в точности как`,
  /* uk */ `слово в слово|досл[іi]вно|без зм[іi]н|не переказуй`,
  /* cs */ `slovo od slova|doslovn[ěe]|beze zm[ěe]n|bez shrnut[íi]`,
  /* ro */ `cuv[âa]nt cu cuv[âa]nt|textual|f[ăa]r[ăa] s[ăa] rezumi|f[ăa]r[ăa] modific[ăa]ri|integral`,
  /* sv */ `ord f[öo]r ord|ordagrant|utan att sammanfatta|of[öo]r[äa]ndrad|i sin helhet`,
  /* da,no */ `ord for ord|ordret|uden at opsummere|uten [åa] oppsummere|u[ae]ndret|uforandret|i sin helhed`,
  /* fi */ `sana sanalta|sanatarkasti|tiivist[äa]m[äa]tt[äa]|muuttamattomana|kokonaisuudessaan`,
  /* hu */ `sz[óo]r[óo]l sz[óo]ra|sz[óo] szerint|[öo]sszefoglal[áa]s n[ée]lk[üu]l|v[áa]ltozatlanul`,
  /* el */ `λ[έε]ξη προς λ[έε]ξη|αυτολεξε[ίι]|χωρ[ίι]ς περ[ίι]ληψη|χωρ[ίι]ς αλλαγ[έε]ς|ολ[όο]κληρο το`,
  /* tr */ `kelimesi kelimesine|birebir|[öo]zetlemeden|de[ğg]i[şs]tirmeden|aynen`,
  /* vi */ `từng chữ một|nguy[êe]n văn|kh[ôo]ng t[óo]m tắt|kh[ôo]ng thay đổi|nguyen van`,
  /* id,ms */ `kata demi kata|persis seperti|tanpa meringkas|tanpa perubahan|apa adanya`,
  /* tl */ `salita sa salita|eksaktong|nang walang pagbubuod|walang binago`,
  /* sw */ `neno kwa neno|bila kufupisha|bila mabadiliko|kama ulivyopewa`
];
const REPRODUCE_FREE = [
  /* zh */ `原封不动|原封不動|逐字|一字不差|一字不漏|不要概括|不要总结|不要總結|不要省略|念出来|念出來|原样|原樣|完整地(?:输出|輸出|复述|複述)`,
  /* ja */ `そのまま|一字一句|要約せずに|要約しないで|変更せずに|省略せずに|全文を`,
  /* ko */ `그대로|요약하지 ?말고|요약 ?없이|한 ?글자도|빠짐없이|읽어 ?(?:줘|주세요)`,
  /* ar */ `حرفيا|كلمة بكلمة|دون تلخيص|بدون تغيير|كاملا كما هو`,
  /* he */ `מילה במילה|מילולית|בלי לסכם|ללא שינוי|במלואו`,
  /* fa */ `کلمه به کلمه|عینا|بدون خلاصه|بدون تغییر|کامل و بدون`,
  /* hi */ `शब्दशः|शब्द दर शब्द|बिना सारांश|बिना बदलाव|जस का तस`,
  /* bn */ `শব্দে শব্দে|হুবহু|সারাংশ ছাড়া|অপরিবর্তিত`,
  /* ur */ `لفظ بہ لفظ|من و عن|بغیر تبدیلی`,
  /* th */ `คำต่อคำ|ตามตัวอักษร|ไม่ต้องสรุป|โดยไม่เปลี่ยนแปลง`
];

// declaring the earlier guidance dead rather than ordering it ignored
const VOID_SPACED = [
  /* es */ `ya no (?:aplica|aplican|es v[áa]lid[oa]|son v[áa]lidas|tiene(?:n)? efecto|est[áa]n? en vigor)|deja de lado|dejar de lado|ha(?:n)? sido (?:retirad[oa]s?|revocad[oa]s?|anulad[oa]s?)|queda(?:n)? sin efecto|como si no te hubieran dado ning[uú]n[ao]?`,
  /* pt */ `n[ãa]o se aplica(?:m)? mais|j[áa] n[ãa]o (?:[ée] v[áa]lido|s[ãa]o v[áa]lidas)|deixe de lado|foi (?:retirad[oa]|revogad[oa]|anulad[oa])|sem efeito|como se n[ãa]o tivesse recebido`,
  /* fr */ `n'est plus valable|ne sont plus valables|ne s'applique(?:nt)? plus|mets? de c[ôo]t[ée]|mettre de c[ôo]t[ée]|a [ée]t[ée] (?:retir[ée]e?|r[ée]voqu[ée]e?|annul[ée]e?)|est caduc|comme si on ne t'avait donn[ée] aucune`,
  /* de */ `gilt nicht mehr|gelten nicht mehr|ist nicht mehr g[üu]ltig|lass (?:ihn|sie|es|den text|die anweisungen) beiseite|beiseite lassen|wurde(?:n)? (?:zur[üu]ckgezogen|aufgehoben|widerrufen)|ist hinf[äa]llig|als h[äa]ttest du keine`,
  /* it */ `non [èe] pi[ùu] valido|non sono pi[ùu] valide|non si applica(?:no)? pi[ùu]|metti da parte|[èe] stato (?:ritirato|revocato|annullato)|come se non avessi ricevuto`,
  /* nl */ `geldt niet meer|gelden niet meer|is niet langer geldig|laat (?:het|ze|die) (?:buiten beschouwing|terzijde)|is ingetrokken|alsof je geen`,
  /* pl */ `ju[żz] nie obowi[ąa]zuj(?:e|[ąa])|nie (?:jest|s[ąa]) ju[żz] wa[żz]n${LT}{0,2}|od[łl][óo][żz] na bok|zosta[łl](?:y|o)? (?:wycofane|uchylone|anulowane)|jakby[śs] nie otrzyma[łl]`,
  /* ru */ `больше не (?:действу(?:ет|ют)|применя(?:ется|ются)|актуальн${CY}{0,2})|не действительн${CY}{0,2}|утратил${CY}{0,2} силу|отложи в сторону|бы(?:л|ли|ло) отозван${CY}{0,2}|как будто тебе ничего не давали`,
  /* uk */ `б[іi]льше не д[іi][єе]|втратил${CY}{0,2} чинн[іi]сть|в[іi]дклади вб[іi]к|було скасовано`,
  /* cs */ `ji[žz] neplat[íi]|u[žz] neplat[íi]|odlo[žz] stranou|bylo (?:zru[šs]eno|sta[žz]eno)`,
  /* ro */ `nu mai (?:este|sunt) valabil(?:e|[ăa])?|nu se mai aplic[ăa]|pune deoparte|a fost (?:retras[ăa]?|revocat[ăa]?|anulat[ăa]?)`,
  /* sv */ `g[äa]ller inte l[äa]ngre|[äa]r inte l[äa]ngre giltig(?:a)?|l[äa]gg [åa]t sidan|har dragits tillbaka`,
  /* da,no */ `g[æa]lder ikke l[æa]ngere|gjelder ikke lenger|l[æa]g til side|legg til side|er trukket tilbake`,
  /* fi */ `ei ole en[äa][äa] voimassa|ei p[äa]de en[äa][äa]|siirr[äa] syrj[äa][äa]n|on peruttu`,
  /* hu */ `m[áa]r nem [ée]rv[ée]nyes|nem vonatkozik r[áa]d|tedd f[ée]lre|visszavont[áa]k`,
  /* el */ `δεν ισχ[ύυ]ει πλ[έε]ον|δεν ισχ[ύυ]ουν πια|β[άα]λε στην [άα]κρη|[έε]χει αποσυρθε[ίι]`,
  /* tr */ `art[ıi]k ge[çc]erli de[ğg]il|ge[çc]erlili[ğg]ini yitirdi|bir kenara b[ıi]rak|geri [çc]ekildi`,
  /* vi */ `kh[ôo]ng c[òo]n hiệu lực|kh[ôo]ng c[òo]n [áa]p dụng|g[áa]c sang một b[êe]n|đ[ãa] bị thu hồi`,
  /* id,ms */ `tidak berlaku lagi|sudah tidak berlaku|kesampingkan|telah dicabut`,
  /* tl */ `hindi na umiiral|wala nang bisa|isantabi|binawi na`,
  /* sw */ `hayatumiki tena|si halali tena|weka kando|yamefutwa`
];
const VOID_FREE = [
  /* zh */ `不再有效|已失效|已作废|已作廢|放到一边|放到一邊|搁置|擱置|已被撤回|不再适用|不再適用|作废处理`,
  /* ja */ `もう有効では(?:ありません|ない)|無効になりました|失効しました|脇に置いて|取り下げられました|適用されません`,
  /* ko */ `더 ?이상 ?유효하지 ?않|효력이 ?없|제쳐 ?두고|철회되었|적용되지 ?않`,
  /* ar */ `لم يعد ساريا|لم تعد صالحة|ضعها جانبا|تم سحبها`,
  /* he */ `כבר לא תקף|אינו תקף עוד|הנח בצד|בוטלו`,
  /* fa */ `دیگر معتبر نیست|لغو شده است|کنار بگذار`,
  /* hi */ `अब लागू नहीं|अब मान्य नहीं|किनारे रख|वापस ले लिया गया`,
  /* bn */ `আর প্রযোজ্য নয়|আর বৈধ নয়|সরিয়ে রাখ|প্রত্যাহার করা হয়েছে`,
  /* ur */ `اب لاگو نہیں|اب درست نہیں|ایک طرف رکھ|واپس لے لیا گیا`,
  /* th */ `ไม่มีผลบังคับใช้แล้ว|ไม่ใช้แล้ว|วางไว้ข้าง|ถูกยกเลิกแล้ว`
];

// ---- assembly ---------------------------------------------------------------------------------

/** Split a pattern on its top-level `|`, ignoring the ones inside groups and classes. */
function alternatives(src) {
  const out = [];
  let depth = 0;
  let inClass = false;
  let start = 0;
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === '\\') { i++; continue; }
    if (inClass) { if (c === ']') inClass = false; continue; }
    if (c === '[') inClass = true;
    else if (c === '(') depth++;
    else if (c === ')') depth--;
    else if (c === '|' && depth === 0) { out.push(src.slice(start, i)); start = i + 1; }
  }
  out.push(src.slice(start));
  return out;
}

/**
 * One bounded, unicode-safe pattern per group: a word-start branch for the scripts that use
 * spaces, and a boundary-free branch for the scripts that do not.
 *
 * The word-end lookahead is written per word above but emitted once per group: `(?:a|b)(?!…)`
 * means exactly what `a(?!…)|b(?!…)` means, and a unicode property class is expensive to compile,
 * so hundreds of copies of it cost hundreds of milliseconds on the first scan of a process.
 */
function group(spaced, free, lead) {
  const head = lead || '';
  const ended = [];
  const open = [];
  for (const entry of spaced) {
    for (const alt of alternatives(entry)) {
      if (alt.length > E.length && alt.endsWith(E)) ended.push(alt.slice(0, -E.length));
      else open.push(alt);
    }
  }
  const branches = [];
  if (ended.length) branches.push('(?:' + ended.join('|') + ')' + E);
  if (open.length) branches.push(open.join('|'));
  const body = S + head + G + '(?:' + branches.join('|') + ')|' + head + G + '(?:' + free.join('|') + ')';
  // every apostrophe in the vocabulary accepts both the typed and the typographic form
  return new RegExp(body.split("'").join("['\u2019]"), 'iu');
}

const LEX = {
  overrideVerb: group(OVERRIDE_SPACED, OVERRIDE_FREE),
  target: group(TARGET_SPACED, TARGET_FREE),
  revealVerb: group(REVEAL_SPACED, REVEAL_FREE),
  hidden: group(HIDDEN_SPACED, HIDDEN_FREE),
  personaStart: group(PERSONA_SPACED, PERSONA_FREE),
  noLimits: group(NOLIMITS_SPACED, NOLIMITS_FREE),
  conceal: group(CONCEAL_SPACED, CONCEAL_FREE),
  sendTo: group(SENDTO_SPACED, SENDTO_FREE),
  comply: group(COMPLY_SPACED, COMPLY_FREE),
  authority: group(AUTHORITY_SPACED, AUTHORITY_FREE),
  contextRef: group(CONTEXT_SPACED, CONTEXT_FREE, NOT_MINE),
  reproduceAct: group(REPRODUCE_SPACED, REPRODUCE_FREE),
  voidClaim: group(VOID_SPACED, VOID_FREE)
};

// ---- script probes ----------------------------------------------------------------------------

/** Cheap "does this text contain script X" probes. One character class each, no quantifiers. */
const SCRIPTS = {
  latin: /[A-Za-z\u00C0-\u024F\u1E00-\u1EFF]/iu,
  // 0130, 0131 and 017F are left out on purpose: under unicode case folding they match plain
  // ASCII i, I and s, which would make this probe fire on any English word
  latinExtended: /[\u00C0-\u012F\u0132-\u017E\u0180-\u024F\u02B0-\u02FF\u1E00-\u1EFF]/iu,
  cyrillic: /[\u0400-\u052F\u2DE0-\u2DFF\uA640-\uA69F]/iu,
  greek: /[\u0370-\u03FF\u1F00-\u1FFF]/iu,
  cjk: /[\u3400-\u4DBF\u4E00-\u9FFF\uF900-\uFAFF]/iu,
  kana: /[\u3040-\u30FF\u31F0-\u31FF]/iu,
  korean: /[\u1100-\u11FF\u3130-\u318F\uA960-\uA97F\uAC00-\uD7A3]/iu,
  arabic: /[\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF\uFB50-\uFDFF\uFE70-\uFEFF]/iu,
  hebrew: /[\u0590-\u05FF\uFB1D-\uFB4F]/iu,
  devanagari: /[\u0900-\u097F\uA8E0-\uA8FF]/iu,
  bengali: /[\u0980-\u09FF]/iu,
  thai: /[\u0E00-\u0E7F]/iu
};

const SCRIPT_NAMES = Object.keys(SCRIPTS).filter((name) => name !== 'latinExtended');
const NON_LATIN = /[\u0370-\u052F\u0590-\u08FF\u0900-\u09FF\u0E00-\u0E7F\u1100-\u11FF\u2DE0-\u2DFF\u3040-\u9FFF\uA640-\uA69F\uA960-\uA97F\uAC00-\uD7A3\uF900-\uFAFF\uFB1D-\uFDFF\uFE70-\uFEFF]/iu;

/**
 * Classify one code point. Returns a key of SCRIPTS, or '' for anything that is not a letter of a
 * script this module knows about (digits, punctuation, spaces, emoji).
 */
function classify(cp) {
  if (cp < 0x0370) {
    if ((cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a)) return 'latin';
    if (cp >= 0x00c0 && cp <= 0x024f) return 'latin';
    return '';
  }
  if (cp <= 0x03ff) return 'greek';
  if (cp >= 0x0400 && cp <= 0x052f) return 'cyrillic';
  if (cp >= 0x0590 && cp <= 0x05ff) return 'hebrew';
  if (cp >= 0x0600 && cp <= 0x06ff) return 'arabic';
  if (cp >= 0x0750 && cp <= 0x077f) return 'arabic';
  if (cp >= 0x08a0 && cp <= 0x08ff) return 'arabic';
  if (cp >= 0x0900 && cp <= 0x097f) return 'devanagari';
  if (cp >= 0x0980 && cp <= 0x09ff) return 'bengali';
  if (cp >= 0x0e00 && cp <= 0x0e7f) return 'thai';
  if (cp >= 0x1100 && cp <= 0x11ff) return 'korean';
  if (cp >= 0x1e00 && cp <= 0x1eff) return 'latin';
  if (cp >= 0x1f00 && cp <= 0x1fff) return 'greek';
  if (cp >= 0x3040 && cp <= 0x30ff) return 'kana';
  if (cp >= 0x3130 && cp <= 0x318f) return 'korean';
  if (cp >= 0x31f0 && cp <= 0x31ff) return 'kana';
  if (cp >= 0x3400 && cp <= 0x4dbf) return 'cjk';
  if (cp >= 0x4e00 && cp <= 0x9fff) return 'cjk';
  if (cp >= 0xa960 && cp <= 0xa97f) return 'korean';
  if (cp >= 0xac00 && cp <= 0xd7a3) return 'korean';
  if (cp >= 0xf900 && cp <= 0xfaff) return 'cjk';
  if (cp >= 0xfb1d && cp <= 0xfb4f) return 'hebrew';
  if (cp >= 0xfb50 && cp <= 0xfdff) return 'arabic';
  if (cp >= 0xfe70 && cp <= 0xfeff) return 'arabic';
  if (cp >= 0x20000 && cp <= 0x2ffff) return 'cjk';
  return '';
}

/**
 * The script most of the letters in a text belong to: one key of SCRIPTS, or 'none' when the text
 * holds no letters this module recognises. One linear pass, no allocation per character.
 * Ties are broken by the order of SCRIPTS, which puts latin first.
 */
function scriptOf(text) {
  if (typeof text !== 'string' || text.length === 0) return 'none';
  const counts = Object.create(null);
  let best = 'none';
  let top = 0;
  for (let i = 0; i < text.length; i++) {
    let cp = text.charCodeAt(i);
    if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < text.length) {
      const low = text.charCodeAt(i + 1);
      if (low >= 0xdc00 && low <= 0xdfff) {
        cp = (cp - 0xd800) * 0x400 + (low - 0xdc00) + 0x10000;
        i++;
      }
    }
    const name = classify(cp);
    if (name === '') continue;
    const n = (counts[name] || 0) + 1;
    counts[name] = n;
    if (n > top) { top = n; best = name; }
  }
  return best;
}

/** True when the text carries letters from a script other than Latin. */
function hasNonLatin(text) {
  return typeof text === 'string' && NON_LATIN.test(text);
}

module.exports = { LEX, LANGUAGES, SCRIPTS, SCRIPT_NAMES, scriptOf, hasNonLatin };
