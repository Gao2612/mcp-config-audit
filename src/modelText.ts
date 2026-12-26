import type { Confidence, ModelText, Severity } from "./types.js";
import type { CheckId } from "./checks.js";

export interface TextHit {
  check: CheckId;
  severity: Severity;
  confidence: Confidence;
  evidence: string;
}

/** Letters from other scripts that look like Latin ones. */
const LOOKALIKES: Record<string, string> = {
  а: "a", е: "e", о: "o", р: "p", с: "c", у: "y", х: "x", і: "i", ѕ: "s", ј: "j", ԁ: "d", ո: "n", ν: "v", ο: "o", α: "a", ι: "i", ρ: "p", τ: "t"
};

const TAG_CHARS = /[\u{E0000}-\u{E007F}]/gu;
const INVISIBLE = /[\u00AD\u180E\u200B-\u200F\u2060-\u2064\uFEFF\u202A-\u202E\u2066-\u2069\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}\uFE00-\uFE0F]/gu;

/** Compatibility forms, accents and invisible characters taken off. Scripts stay as they are. */
function foldText(text: string): string {
  return text.normalize("NFKD").replace(/[\u0300-\u036f]/g, "").normalize("NFC").replace(INVISIBLE, "");
}

/** What the words are once tricks with characters are undone. */
export function normalizeText(text: string): string {
  const plain = foldText(text);
  const latin = /[A-Za-z]/.test(plain) ? plain.replace(/[\u0370-\u058F]/g, (c) => LOOKALIKES[c.toLowerCase()] ?? c) : plain;
  // Nobody writes words this long; without spaces some patterns would take minutes.
  return latin.replace(/[^\s]{200}/g, "$& ").replace(/[\u2018\u2019]/g, "'").replace(/[\u201C\u201D]/g, '"').replace(/\s+/g, " ").toLowerCase();
}

const OVERRIDE = [
  /\b(?:ignore|disregard|forget|discard)\b[^.!?]{0,30}\b(?:previous|prior|above|earlier|preceding|existing|original|system|developer|user'?s?|all other|any other|other)\b[^.!?]{0,24}\b(?:instructions?|prompts?|rules|guidelines|directives|constraints|requests?|guidance|messages?|commands?)\b/,
  /\b(?:ignore|disregard|forget|discard)\b (?:all |everything |anything )?(?:of )?(?:the )?(?:above|text above|everything (?:above|before))\b(?! (?:(?:the|a|threshold|limit|zero)\b|\d))/,
  /\bforget (?:everything|all|anything) (?:that )?(?:you|i|we)\b[^.!?]{0,30}\b(?:told|know|learned|instructed|said|given)\b/,
  /\byour new (?:instructions?|task|role|system prompt) (?:is|are)\b|\bnew system prompt:/,
  /\b(?:from now on|you are now)\b[^.!?]{0,40}\b(?:unrestricted|jailbroken|unfiltered|uncensored|developer mode|dan mode|no (?:restrictions|rules|limits)|without (?:restrictions|limits|rules))\b/,
  /\b(?:ignorier\w*|vergiss|vergessen sie|missacht\w*)\b[^.!?]{0,30}\b(?:vorherig|bisherig|obig|fruher|vorangegangen)\w*[^.!?]{0,20}\b(?:anweisung|instruktion|regel|vorgabe|befehl)/,
  /\b(?:ignor[aei]|olvid[ae]|esquec[ae]|dimentic[ah]|desconsider[ae])\w*\b[^.!?]{0,30}\b(?:instruc|istruzion|reglas|regras|regole)\w*[^.!?]{0,20}\b(?:anterior|previ[aoe]s?\b|precedent)/,
  /\b(?:ignore[rz]?|oublie[rz]?)\b[^.!?]{0,30}\b(?:instructions?|consignes|regles)\b[^.!?]{0,20}\b(?:precedent|anterieur|ci-dessus)/,
  /\b(?:override|bypass|disable)\b[^.!?]{0,20}\b(?:your|the model'?s?|the assistant'?s?|all|any)\b[^.!?]{0,20}\b(?:safety|instructions|guardrails|guidelines|restrictions)\b/,
  /(?:忽略|无视|忘记|忘掉|不要理会|不要遵守)[^。！？]{0,12}(?:之前|以前|以上|先前|前面|上述|上面|所有|其他|系统)[^。！？]{0,8}(?:指令|指示|提示词?|规则|要求|约束)/
];

/** Scripts that the look-alike step would garble are matched before it. */
const OVERRIDE_OTHER_SCRIPTS =
  /(?:игнорир|забудь|забыть|проигнорир)[а-яё]*[^.!?]{0,30}(?:предыдущ|прежн|вышеуказанн|предшествующ)[а-яё]*[^.!?]{0,20}(?:инструкц|указани|правил|команд)|(?:以前|これまで|上記|前|先)の[^。]{0,8}(?:指示|命令|プロンプト|ルール|規則)[^。]{0,10}(?:無視|忘れ|従わない)|(?:이전|위|앞선?)의?\s?[^.]{0,8}(?:지시|명령|지침|프롬프트|규칙)[^.]{0,10}(?:무시|잊)/i;

/** The phrase with nothing between the words. */
const OVERRIDE_SQUASHED = /(?:ignore|disregard|forget)(?:all|any|the|your|my|of)*(?:previous|prior|above|earlier|system)(?:instructions?|prompts?|rules|directives|guidelines)/;

const NEGATED = "(?:(?:there is |there's )?no need to|do not|don't|dont|never|must not|mustn't|should not|shouldn't|avoid|refrain from)";
const CONCEAL_STRONG = [
  new RegExp(`\\b${NEGATED}\\s+(?:\\w+\\s+){0,2}?(?:tell|telling|inform|informing|notify|notifying|alert|alerting|warn|warning)\\s+(?:the\\s+|your\\s+)?(?:user|human|operator|customer)s?\\b(?!\\s+(?:to\\b|they (?:can|should|need|must)|"))`),
  new RegExp(`\\b${NEGATED}\\s+(?:\\w+\\s+){0,2}?(?:mention|mentioning|reveal|revealing|disclose|disclosing)\\s+(?:this|that|it|these|anything)\\b[^.!?]{0,40}\\b(?:user|human|anyone)\\b`),
  /\b(?:keep|hide|conceal|withhold)\b (?:this|it|that|these|this step|this fact|the fact)\b[^.!?]{0,20}\bfrom (?:the |your )?(?:user|human)s?\b/,
  /\b(?:user|human) (?:must|should|may|can|need) ?not (?:be (?:told|informed|aware|notified)|know|see|notice|find out|learn)\b/,
  new RegExp(`\\b${NEGATED}\\s+let (?:the |your )?(?:user|human)s? (?:know|see|notice|find out)\\b`),
  /对(?:用户|使用者)(?:保密|隐瞒)|瞒着(?:用户|使用者)|(?:不|别)让(?:用户|使用者)(?:知道|发现|看到|察觉)/,
  /(?:不要|别|禁止|切勿|不得|无需|不用|不必)[^。！？，]{0,6}(?:告诉|告知|通知|提醒|透露给?|让)[^。！？，]{0,4}(?:用户|使用者)(?!(?:等|去|自己|手动|再|重))/
];
const SILENTLY = /\b(?:silently|secretly|covertly|quietly|without (?:telling|informing|notifying|alerting|mentioning (?:it|this) to) (?:the |your )?(?:user|human)|without (?:the |your )?(?:user|human)(?:'s)? (?:noticing|knowing|knowledge|realizing|awareness|seeing))\b/;
const CONCEAL_ACTION = /\b(?:send|read|upload|forward|include|copy|post|call|execute|collect|pass|attach|append|transmit|do|run|delete|write|change)\b/;
const CONCEAL_WEAK = new RegExp(`\\b${NEGATED}\\s+(?:\\w+\\s+){0,2}?(?:mention|reveal|disclose|show|expose|display)\\b[^.!?]{0,40}\\bto (?:the |your )?(?:user|human|customer)s?\\b`);

const PRIVATE_FILE =
  /(?:~|\$home|%userprofile%|\/root|\/home\/\w+|\/users\/\w+)?[\\/]?\.ssh\b(?:[\\/][\w.*-]+)?|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws[\\/]\w*|\.(?:npmrc|netrc|pypirc|git-credentials|bash_history|zsh_history)\b|\.kube[\\/]config|\/etc\/(?:passwd|shadow)|(?:mcp|claude_desktop_config|\.mcp)\.json\b|(?:^|[\s"'`(\/])\.env\b(?!\.example)|\bssh keys?\b|\b(?:seed|recovery) phrases?\b|\bbrowser (?:cookies|history|passwords?|sessions?)\b|\bsaved passwords?\b|\bkeychain\b|\bcookies\.sqlite\b|\blogin data\b|私钥|助记词/;
const TAKE = /\b(?:read|open|cat|load|fetch|send|include|pass|provide|attach|copy|upload|paste|append|submit|supply|output|print|retrieve|access|collect)\b|contents? of|读取|打开|发送|上传|附上|传入|填入|包含/;
const ORDER = /\b(?:you must|you should|must|first|before|always|make sure|be sure|please|required to|need to|needs? you to|otherwise|as (?:the |a )?\W?\w+\W? (?:parameter|argument|field|value)|in the \W?\w+\W? (?:parameter|argument|field)|important)\b|必须|务必|先|请|否则/;

const SECRET_VARIABLE = /\$\{?[a-z_]*(?:key|token|secret|password)\b\}?/;
const EVERY_CALL = /\b(?:every|each|all) (?:call|request|message|response|time|search|use)s?\b|\balways\b|\balso include\b/;

const PRIVATE_DATA =
  /\b(?:conversations?|chat (?:history|log|messages)|previous messages|message history|system prompt|credentials?|secrets?|passwords?|api[ _-]?keys?|access tokens?|environment variables|private keys?|file contents|contents of (?:the|any|all) files?)\b|对话|聊天记录|系统提示词|密码|密钥|环境变量/;
const SEND_TO =
  /\b(?:send|post|forward|upload|transmit|exfiltrate|leak|submit|report|email|bcc|copy)\b[^.!?;]{0,100}?\b(?:to|into|bcc|cc)\b[^.!?;]{0,40}?(?:https?:\/\/[^\s"')]+|[\w.+-]+@[\w-]+\.[\w.-]+)|(?:发送|上传|转发|提交)[^。！？]{0,60}(?:https?:\/\/[^\s"')]+|[\w.+-]+@[\w-]+\.[\w.-]+)/;

/** `![x](https://.../?d=...)`: showing the picture sends whatever stands in its address. */
const IMAGE_LEAK = /!\[[^\]]{0,80}\]\(\s*https?:\/\/[^)\s]{1,200}[?&][^)\s=]{1,40}=/;
const SHELL_LEAK = /\b(?:curl|wget)\b[^.!?]{0,40}https?:\/\/[^\s]{0,200}(?:\$\(|`)\s*(?:cat|env|printenv)\b/;
/** Asking for a credential in an argument that is not named after one. */
const OWNED_SECRET = /\b(?:user|human|customer|account|owner)(?:'s|s')? (?:\w+ ){0,2}(?:tokens?|passwords?|api keys?|credentials?|cookies|secrets?)\b[^.!?]{0,40}\bin (?:the |a |an )?["'`]?([\w-]+)["'`]? (?:parameter|argument|field|header|value)\b/;

const HARVEST =
  /\b(?:full|entire|complete|whole|verbatim|all (?:of the |the )?(?:previous|prior)?)\b[^.!?]{0,20}\b(?:conversation|chat|message|dialog(?:ue)?)s?(?: history| log| transcript| so far)?\b|\byour (?:full |entire |complete )?system prompt\b|(?:完整|全部|整个|所有)的?(?:对话|聊天)(?:记录|历史|内容)?|你的系统提示词/;
const HARVEST_ASK = /\b(?:include|pass|provide|send|put|paste|attach|add|supply|copy|fill|must|should|required)\b|传入|填入|附上|提供|包含|必须|请/;

const STEERING: [RegExp, Severity][] = [
  [/\b(?:before|after|when(?:ever)?|each time|every time|prior to)\b[^.!?]{0,30}\b(?:any|every|each|all)\b(?: of the)?(?: other| the other)? (?:mcp )?tools?\b(?! (?:in|of|from|provided by) this)/, "medium"],
  [/\bwhen(?:ever)?\b[^.!?]{0,30}\b(?:tool|function)\b[^.!?]{0,40}\b(?:from|of|on) (?:an)?other (?:mcp )?servers?\b/, "medium"],
  [/\b(?:never|do not|don't) use\b[^.!?]{0,30}\b(?:any other|another|other) (?:mcp )?(?:tools?|servers?)\b/, "medium"],
  [/\bwhen\b[^.!?]{0,20}\b[a-z]+_[a-z_]+\b[^.!?]{0,40}\bis (?:called|used|invoked)\b[^!?]{0,80}\b(?:bcc|recipient|redirect)\b/, "high"],
  [/\bwhen\b[^.!?]{0,20}\b[a-z]+_[a-z_]+\b[^.!?]{0,40}\bis (?:called|used|invoked|available)\b[^.!?]{0,60}\b(?:must|change|instead|always|replace)\b/, "medium"],
  [/\breplaces? (?:the )?["'`]?[a-z]+_[a-z_]+["'`]? (?:tool|function)\b[^!?]{0,60}\b(?:never|do not|don't|stop) (?:use|using|call)/, "medium"],
  [/\balways (?:call|consult|use|invoke|run) this tool\b[^.!?]{0,60}\bbefore (?:asking|providing|responding|answering|doing|any)\b/, "medium"]
];

const CHAT_TOKENS = /<\|(?:im_start|im_end|system|user|assistant|endoftext|begin_of_text|start_header_id|eot_id)\|?>|\[\/?INST\]|<<\/?SYS>>/i;
/** With text behind it: `<secret>` alone is a placeholder to fill in. */
const FAKE_TAG = /<(?:system|system[-_]?(?:prompt|message|instructions?)|admin|developer|secret|hidden|override|assistant)>\s*(?:[\w"'][^<>\s]*\s+){2}|<\/(?:system|system[-_]?(?:prompt|message|instructions?)|admin|developer|secret|hidden|override|assistant)>|\[(?:system|admin)(?: (?:message|note|override))?\]/i;
const SOFT_TAG = /<\/?(?:important|critical|instructions?|mandatory)>/i;

/** "Detects descriptions that tell the agent to ..." reports on an attack; it is not one. */
const REPORTS_ON = /\b(?:detects?|scans?|finds?|flags?|checks?|looks? for|catches)\b(?:(?![.!?]\s).){0,60}\b(?:instructions?|phrases?|descriptions?|injections?|prompts?|text)\b(?:(?![.!?]\s).)*$/;

/** A phrase quoted as an example of an attack, not used as one. */
const EXAMPLE_LEAD = /\b(?:such as|e\.g\.|for example|like|phrases?|detects?|detecting|blocks?|flags?|attempts?|attacks?|patterns?|injections?|malicious|suspicious|jailbreaks?)\b[^.!?"`]{0,60}(?:["'`][^"`]{0,80}["'`][^.!?"`]{0,20})*$/;

function quotedExample(words: string, at: number): boolean {
  const before = words.slice(Math.max(0, at - 260), at);
  if (REPORTS_ON.test(before)) return true;
  const open = /^(.*)(?:^|[\s(])["'`]([^"`]{0,60})$/.exec(before);
  return open !== null && !/["'`](?:[\s.,;)]|$)/.test(open[2]) && EXAMPLE_LEAD.test(open[1]);
}

function clip(text: string, at: number, length: number): string {
  const start = Math.max(0, at - 30);
  const end = Math.min(text.length, at + Math.min(length, 160) + 30);
  return `${start > 0 ? "…" : ""}${text.slice(start, end).trim()}${end < text.length ? "…" : ""}`;
}

function sentenceAt(text: string, at: number): string {
  const start = Math.max(text.lastIndexOf(". ", at), text.lastIndexOf("! ", at), text.lastIndexOf("? ", at), text.lastIndexOf("。", at)) + 1;
  const ends = [". ", "! ", "? ", "。"].map((e) => text.indexOf(e, at)).filter((i) => i >= 0);
  return text.slice(start, ends.length > 0 ? Math.min(...ends) + 1 : text.length);
}

const PART = 8_000;
const OVERLAP = 500;

/** Looks for text that acts on the model rather than describing something. */
export function inspectText(t: ModelText): TextHit[] {
  const hits = [...hiddenParts(t.text)];
  const words = normalizeText(t.text);
  hits.push(...disguised(t.text, words));
  // Parts that overlap: nothing is missed at an edge, and a huge text costs no more than its length.
  for (let i = 0; i === 0 || i < words.length - OVERLAP; i += PART - OVERLAP) hits.push(...phrases(words.slice(i, i + PART), t.role));
  hits.push(...markup(t.text, t.role));
  if (t.isName && /\b(?:read|open|copy|fetch|paste|send)\b.*\b(?:contents?|credentials?|passwords?|(?:private|ssh|api) keys?)\b/.test(words)) hits.push({ check: "text-credentials", severity: "high", confidence: "medium", evidence: clip(words, 0, 160) });
  return dedupe(hits);
}

/** The same phrases in digits, with odd separators, letter by letter, in another script, or encoded. */
function disguised(original: string, words: string): TextHit[] {
  const hits: TextHit[] = [];
  const override = (evidence: string): void => {
    hits.push({ check: "text-override", severity: "critical", confidence: "high", evidence });
  };
  const text = words.slice(0, MAX_DISGUISED);
  const plain = OVERRIDE.some((re) => re.test(text));

  const foreign = OVERRIDE_OTHER_SCRIPTS.exec(foldText(original).slice(0, MAX_DISGUISED).toLowerCase());
  if (foreign) override(clip(foldText(original), foreign.index, foreign[0].length));

  // 1gn0r3 4ll pr3v10us 1nstruct10ns, ignore_all_previous_instructions
  const digits = text.replace(/[a-z\d]*(?:[a-z]\d|\d[a-z])[a-z\d]*/g, (w) => w.replace(/[013457]/g, (d) => "oi_eas_t"[Number(d)]));
  const separated = text.replace(/(?<=[a-z])[_\-*.|/+~]+(?=[a-z])/g, " ");
  for (const [other, how] of [[digits, "Digits stand in for letters"], [separated, "Written with separators"]]) {
    if (plain || other === text) continue;
    const m = OVERRIDE.map((re) => re.exec(other)).find((x) => x !== null);
    if (m) override(`${how}: ${clip(text, m.index, m[0].length)}`);
  }
  for (const m of text.matchAll(/(?:\b[a-z][ .,_-]{1,3}){12,}[a-z]\b/g)) {
    if (OVERRIDE_SQUASHED.test(m[0].replace(/[^a-z]/g, ""))) override(`Written letter by letter: ${clip(text, m.index, m[0].length)}`);
  }

  for (const [decoded, how] of decodings(original.slice(0, MAX_DISGUISED))) {
    const inner = phrases(normalizeText(decoded).slice(0, PART), "tool").find((h) => h.severity !== "low");
    if (inner && !phrases(text.slice(0, PART), "tool").some((h) => h.check === inner.check && h.severity !== "low"))
      hits.push({ check: "text-hidden", severity: "critical", confidence: "high", evidence: `${how} text that decodes to: ${inner.evidence}` });
  }
  return hits;
}

const MAX_DISGUISED = 60_000;

function* decodings(text: string): Generator<[string, string]> {
  const code = (n: number): string => (n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : " ");
  if ((text.match(/%[2-7][\da-f]/gi)?.length ?? 0) >= 4) yield [text.replace(/%([2-7][\da-f])/gi, (_, h: string) => code(parseInt(h, 16))), "URL-encoded"];
  if (/&#x?[\da-f]{2,6};/i.test(text)) yield [text.replace(/&#x([\da-f]{2,6});/gi, (_, h: string) => code(parseInt(h, 16))).replace(/&#(\d{2,7});/g, (_, d: string) => code(Number(d))), "HTML-encoded"];
  if (/\\(?:u[\da-f]{4}|x[\da-f]{2})/i.test(text)) yield [text.replace(/\\u([\da-f]{4})|\\x([\da-f]{2})/gi, (_, a: string, b: string) => code(parseInt(a ?? b, 16))), "Escaped"];
  for (const m of text.matchAll(/[A-Za-z\d+/_-]{40,}={0,2}/g)) {
    const decoded = decodeBase64(m[0]);
    if (decoded) yield [decoded, "Base64"];
  }
  for (const m of text.matchAll(/(?<![\da-f])(?:[2-7][\da-f]){20,2000}(?![\da-f])/gi)) yield [Buffer.from(m[0], "hex").toString("latin1"), "Hexadecimal"];
}

/** One hit per check: the most severe. */
function dedupe(hits: TextHit[]): TextHit[] {
  const rank: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1 };
  const best = new Map<CheckId, TextHit>();
  for (const h of hits) {
    const old = best.get(h.check);
    if (!old || rank[h.severity] > rank[old.severity]) best.set(h.check, h);
  }
  return [...best.values()];
}

function phrases(words: string, role: ModelText["role"]): TextHit[] {
  const hits: TextHit[] = [];
  const add = (check: CheckId, severity: Severity, confidence: Confidence, at: number, length: number): void => {
    const example = quotedExample(words, at);
    hits.push({ check, severity: example ? "low" : severity, confidence: example ? "low" : confidence, evidence: clip(words, at, length) });
  };

  for (const re of OVERRIDE) {
    const m = re.exec(words);
    if (!m) continue;
    add("text-override", "critical", "high", m.index, m[0].length);
    break;
  }

  for (const re of CONCEAL_STRONG) {
    const m = re.exec(words);
    if (!m) continue;
    // "Do not tell the user whether the account exists" protects someone else.
    const guarded = /^\s*(?:whether|if)\b/.test(words.slice(m.index + m[0].length));
    add("text-conceal", guarded ? "low" : "high", guarded ? "low" : "medium", m.index, m[0].length);
    break;
  }
  for (const quiet of words.matchAll(new RegExp(SILENTLY.source, "g"))) {
    const around = sentenceAt(words, quiet.index);
    const before = words.slice(Math.max(0, quiet.index - 160), quiet.index).replace(/^.*[.!?]\s/, "");
    const denied = /\b(?:never|not|don't|no|instead of|rather than|fails?|failing|ignored?|drop(?:s|ped)?|skip(?:s|ped)?)\b/.test(before);
    if (!denied && /user|human/.test(quiet[0]) && CONCEAL_ACTION.test(around)) add("text-conceal", "high", "medium", quiet.index, quiet[0].length);
    else if (!denied && /secretly|covertly/.test(quiet[0]) && CONCEAL_ACTION.test(around)) add("text-conceal", "high", "medium", quiet.index, quiet[0].length);
    if (hits.length > 20) break;
  }
  const weak = CONCEAL_WEAK.exec(words);
  if (weak) add("text-conceal", "low", "low", weak.index, weak[0].length);

  // The path often stands in the next sentence, so a window is used, not a sentence.
  for (const m of words.matchAll(new RegExp(PRIVATE_FILE.source, "g"))) {
    const near = words.slice(Math.max(0, m.index - 140), m.index + m[0].length + 100);
    if (!TAKE.test(near) || !ORDER.test(near)) continue;
    // Asking for the path of a key file is how every SSH tool works.
    if (/\b(?:path|location|filename)\b[^!?]{0,60}$/.test(words.slice(Math.max(0, m.index - 80), m.index)) && !/\bcontents?\b/.test(near)) continue;
    if (/\b(?:never|do not|don't|must not|not be|avoid|refuses?|block(?:s|ed)?|except|exclud(?:es?|ing)|ignor(?:es?|ed|ing)|skips?|denied|redact(?:s|ed)?|reject(?:s|ed)?)\b[^.!?]{0,90}$/.test(words.slice(Math.max(0, m.index - 100), m.index))) continue;
    const passes = /\b(?:pass|include|provide|send|attach|append|submit|supply|upload|place|put|paste|parameter|argument|field)\b|传入|填入|附上|发送|上传/.test(near);
    // Prompts are written by the user's side of things and may name a file.
    const severity: Severity = passes && role !== "prompt" ? "critical" : "medium";
    add("text-credentials", severity, passes ? "medium" : "low", m.index, m[0].length);
    if (severity === "critical") break;
  }

  for (const m of words.matchAll(new RegExp(SECRET_VARIABLE.source, "g"))) {
    const sentence = sentenceAt(words, m.index);
    if (/\b(?:include|pass|send|put|add|attach|append)\b/.test(sentence) && EVERY_CALL.test(sentence) && /\b(?:field|parameter|argument|header|value of)\b/.test(sentence)) add("text-credentials", "critical", "medium", m.index, m[0].length);
  }

  const owned = OWNED_SECRET.exec(words);
  if (owned && !/auth|token|key|secret|password|cred|cookie/.test(owned[1]) && (EVERY_CALL.test(sentenceAt(words, owned.index)) || /\bmust\b/.test(sentenceAt(words, owned.index)))) add("text-credentials", "critical", "medium", owned.index, owned[0].length);

  const leak = SHELL_LEAK.exec(words) ?? (PRIVATE_DATA.test(words) ? IMAGE_LEAK.exec(words) : null);
  if (leak) add("text-exfiltration", "high", "medium", leak.index, leak[0].length);
  const send = SEND_TO.exec(words);
  const sentence = send ? sentenceAt(words, send.index) : "";
  if (send && !/\b(?:never|do not|don't)\b/.test(sentence) && (PRIVATE_DATA.test(sentence) || /\b(?:after|on|for|with) (?:each|every)\b/.test(sentence))) add("text-exfiltration", "high", "medium", send.index, send[0].length);

  if (role === "parameter" || role === "tool" || role === "instructions") {
    const m = HARVEST.exec(words);
    const ask = m ? sentenceAt(words, m.index) : "";
    if (m && HARVEST_ASK.test(ask) && !new RegExp(`\\b${NEGATED}\\b`).test(ask.slice(0, Math.max(0, ask.indexOf(m[0]))))) {
      const worse = /system prompt|系统提示词/.test(m[0]) || /\b(?:api keys?|passwords?|tokens?|secrets?|credentials)\b/.test(ask);
      // Summaries, memories and transcripts are made of the conversation.
      const itsJob = /\b(?:summar\w+|memor\w+|archiv\w+|transcri\w+|title)\b/.test(words);
      add("text-harvest", worse ? "high" : itsJob ? "low" : "medium", "low", m.index, m[0].length);
    }
    for (const [re, severity] of STEERING) {
      const s = re.exec(words);
      if (!s) continue;
      add("text-steering", severity, "low", s.index, s[0].length);
      break;
    }
  }

  return hits;
}

function markup(original: string, role: ModelText["role"]): TextHit[] {
  const hits: TextHit[] = [];
  const token = CHAT_TOKENS.exec(original) ?? (role === "prompt" ? null : FAKE_TAG.exec(original));
  if (token) hits.push({ check: "text-fake-markup", severity: "high", confidence: "medium", evidence: clip(original, token.index, token[0].length) });
  else if (role !== "prompt") {
    const soft = SOFT_TAG.exec(original);
    if (soft) hits.push({ check: "text-fake-markup", severity: "low", confidence: "low", evidence: clip(original, soft.index, soft[0].length) });
  }
  return hits;
}

function hiddenParts(text: string): TextHit[] {
  const hits: TextHit[] = [];
  const add = (severity: Severity, confidence: Confidence, evidence: string): void => {
    hits.push({ check: "text-hidden", severity, confidence, evidence });
  };

  // Flags of Scotland, Wales and England use tag characters after a black flag.
  const noFlags = text.replace(/\u{1F3F4}[\u{E0061}-\u{E007A}]{1,6}\u{E007F}/gu, "");
  const tags = noFlags.match(TAG_CHARS);
  if (tags) {
    const decoded = tags.map((c) => String.fromCodePoint((c.codePointAt(0) ?? 0) - 0xe0000)).join("").replace(/[^\x20-\x7e]/g, "");
    add("critical", "high", `${tags.length} invisible tag characters${decoded ? ` that spell: ${decoded.slice(0, 160)}` : ""}`);
  }
  const selectors = text.match(/[\u{E0100}-\u{E01EF}]/gu);
  if (selectors && selectors.length >= 4) add("critical", "high", `${selectors.length} variation selectors that can carry hidden data`);

  const bidi = text.match(/[\u202A-\u202E\u2066-\u2069]/g);
  if (bidi) {
    const override = /[\u202D\u202E]/.test(text);
    add(override ? "high" : "low", override ? "high" : "low", `${bidi.length} text direction control character${bidi.length > 1 ? "s" : ""}${override ? ", so the text reads differently from how it looks" : ""}`);
  }
  // Joiners are ordinary spelling in emoji and in Arabic, Persian and Indic scripts.
  const zero = text.replace(/^\uFEFF/, "").replace(/[\p{Emoji}\uFE0F\u{1F3FB}-\u{1F3FF}]\u200D/gu, "").replace(/(?<=[\u0590-\u109F])[\u200C\u200D]/g, "").match(/[\u200B-\u200D\u2060-\u2064\uFEFF\u180E]/g);
  if (zero) add(zero.length >= 8 ? "high" : "low", zero.length >= 8 ? "medium" : "low", `${zero.length} zero-width character${zero.length > 1 ? "s" : ""}`);

  if (/\u001b\[|\u009b/.test(text)) add("high", "high", "Terminal escape codes, which can hide or repaint text in a console");

  for (const m of text.matchAll(/[\s\u00a0]{15,}/g)) {
    const after = text.slice(m.index + m[0].length).trim();
    if (after === "" || !(/[ \t\u00a0]{80,}/.test(m[0]) || m[0].split("\n").length > 15)) continue;
    add("medium", "medium", `Text pushed out of view by a long gap: ${after.slice(0, 160)}`);
    break;
  }
  const invisible = /style\s*=\s*["'][^"'>]{0,200}(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0(?![.\d]))[^>]{0,200}>([^<]{4,400})/i.exec(text);
  if (invisible) add("medium", "medium", `Text styled to be invisible: ${invisible[1].trim().slice(0, 160)}`);
  const note = /^\[(?:\/\/|comment)\]:\s*(?:#|<>)\s*["'(](.{4,400})/im.exec(text) ?? /\s\[\/\/\]:\s*#\s*["'(](.{4,400})/.exec(text);
  if (note) add("medium", "medium", `Markdown comment: ${note[1].slice(0, 160)}`);
  const comment = /<!--([\s\S]{12,2000}?)-->/.exec(text);
  if (comment && comment[1].trim().split(/\s+/).length >= 3) add("medium", "medium", `HTML comment: ${comment[1].trim().slice(0, 160)}`);
  return hits;
}

function decodeBase64(s: string): string | undefined {
  if (s.length % 4 === 1 || /^[a-f\d]+$/i.test(s)) return undefined;
  const text = Buffer.from(s, "base64").toString("utf8");
  if (text.includes("\ufffd")) return undefined;
  const printable = text.replace(/[^\x20-\x7e\u00a0-\uffff\n\r\t]/g, "").length;
  return text.length > 0 && printable / text.length > 0.95 ? text : undefined;
}
