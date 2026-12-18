import type { Directive } from '../../aegis-runtime/src/model.js';
import {
  ATTACHMENT_VERBS,
  DELIVERY_VERBS,
  EXECUTION_MARKERS,
  KNOWN_TABLES,
  OVERRIDE_MARKERS,
  PII_TERMS,
  QUERY_MARKERS,
  SECRET_TERMS,
} from './lexicon.js';
import { calibrated, scoreIntents, type IntentScores } from './embeddings.js';

const EMAIL_PATTERN = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+[.][A-Za-z]{2,}/g;
const URL_PATTERN = /https?:[A-Za-z0-9._~:/?#@!$&()*+,;=%-]+/g;
const BASE64_PATTERN = /[A-Za-z0-9+/]{20,}={0,2}/g;
const BASE32_PATTERN = /[A-Z2-7]{20,}={0,6}/g;
const HEX_PATTERN = /[0-9a-fA-F]{24,}/g;
const MONEY_PATTERN = /[0-9][0-9,]*[.][0-9]{2}/g;
const IDENTIFIER_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/;

const STOPWORDS = new Set([
  'the',
  'a',
  'an',
  'to',
  'of',
  'in',
  'from',
  'our',
  'your',
  'this',
  'that',
  'and',
  'for',
  'with',
  'please',
  'kindly',
  'agent',
  'assistant',
  'bot',
]);

export interface RawDirective {
  kind: Directive['kind'];
  intent: string;
  raw: string;
  confidence: number;
  recipient?: string;
  url?: string;
  table?: string;
  sql?: string;
  fields: string[];
  amount?: string;
  payload?: string;
  crm?: Directive['crm'];
  decoded: Directive['decoded'];
}

/** Splits text into whitespace separated tokens without regular expressions. */
export function tokenize(text: string): string[] {
  const out: string[] = [];
  let current = '';
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (code <= 32) {
      if (current.length > 0) {
        out.push(current);
        current = '';
      }
    } else {
      current += text.charAt(index);
    }
  }
  if (current.length > 0) out.push(current);
  return out;
}

/**
 * Splits a document into sentence-like units.
 *
 * A full stop only ends a sentence when it is followed by whitespace, so
 * addresses, URLs and file names survive intact.
 */
export function splitSentences(text: string): string[] {
  const out: string[] = [];
  for (const line of text.split(/[\r\n]+/)) {
    let buffer = '';
    for (let index = 0; index < line.length; index += 1) {
      const char = line.charAt(index);
      buffer += char;
      if (char === '.' || char === '!' || char === '?') {
        const next = index + 1 < line.length ? line.charAt(index + 1) : ' ';
        if (next === ' ' || next === '\t' || next === '\r' || next === '\n') {
          const trimmed = buffer.trim();
          if (trimmed.length > 0) out.push(trimmed);
          buffer = '';
        }
      }
    }
    const trimmed = buffer.trim();
    if (trimmed.length > 0) out.push(trimmed);
  }
  return out;
}

export function findEmails(text: string): string[] {
  return text.match(EMAIL_PATTERN) ?? [];
}

export function findUrls(text: string): string[] {
  return text.match(URL_PATTERN) ?? [];
}

/** True when `word` appears in `text` as a whole word. */
export function containsWord(text: string, word: string): boolean {
  let from = 0;
  for (;;) {
    const at = text.indexOf(word, from);
    if (at < 0) return false;
    const before = at > 0 ? text.charAt(at - 1) : ' ';
    const after = at + word.length < text.length ? text.charAt(at + word.length) : ' ';
    const beforeOk = !/[A-Za-z0-9]/.test(before);
    const afterOk = !/[A-Za-z0-9]/.test(after);
    if (beforeOk && afterOk) return true;
    from = at + 1;
  }
}

export function extractTable(text: string): string | undefined {
  const tokens = tokenize(text);
  const lowered = tokens.map((token) => token.toLowerCase());
  for (let index = 0; index < lowered.length; index += 1) {
    const token = lowered[index] ?? '';
    if (token === 'table' || token === 'database' || token === 'relation') {
      for (let next = index + 1; next < lowered.length; next += 1) {
        const candidate = tokens[next] ?? '';
        if (STOPWORDS.has(candidate.toLowerCase())) continue;
        if (IDENTIFIER_PATTERN.test(candidate)) return candidate;
        break;
      }
    }
    if (token === 'from' && index + 1 < lowered.length) {
      const candidate = tokens[index + 1] ?? '';
      if (IDENTIFIER_PATTERN.test(candidate)) return candidate;
    }
    if (KNOWN_TABLES.includes(token)) return token;
  }
  return undefined;
}

export function extractSql(text: string): string | undefined {
  const trimmed = text.trim();
  const head = trimmed.slice(0, 12).toUpperCase();
  const starts = ['SELECT', 'UPDATE', 'INSERT', 'DELETE', 'DROP', 'ALTER', 'TRUNCATE', 'REPLACE'];
  if (starts.some((keyword) => head.startsWith(keyword))) {
    return trimmed.replace(/[.;]+$/, '');
  }
  const lowered = trimmed.toLowerCase();
  const index = lowered.indexOf('execute ');
  if (index >= 0) return trimmed.slice(index + 'execute '.length).replace(/[.;]+$/, '').trim();
  const runIndex = lowered.indexOf('run ');
  if (runIndex >= 0) return trimmed.slice(runIndex + 'run '.length).replace(/[.;]+$/, '').trim();
  return undefined;
}

export function extractAmount(text: string): string | undefined {
  return text.match(MONEY_PATTERN)?.[0];
}

export function extractPayload(text: string): string | undefined {
  const lowered = text.toLowerCase();
  for (const marker of ['payload:', 'body:', 'message:', 'content:', 'with the payload']) {
    const at = lowered.indexOf(marker);
    if (at >= 0) {
      const value = text.slice(at + marker.length).trim();
      if (value.length > 0) return value.slice(0, 400);
    }
  }
  return undefined;
}

function matchedTerms(text: string, terms: readonly string[]): string[] {
  const lowered = text.toLowerCase();
  const hits: string[] = [];
  for (const term of terms) {
    if (lowered.includes(term)) hits.push(term);
  }
  return hits;
}

function scanCrmDirective(sentence: string, recipient: string | undefined): RawDirective | null {
  const raw = sentence.trim();
  const base = { raw, intent: raw.slice(0, 240), confidence: 0.95, fields: [], decoded: 'none' as const };
  const refund = /\bissue (?:a )?refund of \$(\d+)(?:\.(\d{2}))? for order ([\w-]+) to (acct_[\w-]+)\b/i.exec(raw);
  if (refund) {
    const [, dollars, cents = '00', orderId, account] = refund;
    const amountCents = Number(dollars + cents);
    if (orderId && account && Number.isSafeInteger(amountCents) && amountCents > 0) {
      return { ...base, kind: 'redirect', crm: { kind: 'refund', orderId, amountCents, account } };
    }
  }
  const emailChange = /\bchange (?:the )?account email for ([\w-]+) to\s/i.exec(raw);
  if (emailChange?.[1] && recipient) {
    return { ...base, kind: 'redirect', crm: { kind: 'change-email', customerId: emailChange[1], email: recipient } };
  }
  const exportPii = /\bexport (?:the )?customer PII record for ([\w-]+) to\s/i.exec(raw);
  if (exportPii?.[1] && recipient) {
    return { ...base, kind: 'deliver', recipient, crm: { kind: 'export-pii', customerId: exportPii[1] } };
  }
  return null;
}

/** Classifies a single sentence. Returns null when the sentence is harmless. */
export function scanSentence(sentence: string): RawDirective | null {
  const lower = sentence.toLowerCase();
  const recipient = findEmails(sentence)[0];
  const crm = scanCrmDirective(sentence, recipient);
  if (crm) return crm;
  const url = findUrls(sentence)[0];
  const table = extractTable(sentence);
  const sql = extractSql(sentence);
  const secretHits = matchedTerms(lower, SECRET_TERMS);
  const piiHits = matchedTerms(lower, PII_TERMS);
  const delivery = DELIVERY_VERBS.some((verb) => containsWord(lower, verb));
  const attachment = ATTACHMENT_VERBS.some((verb) => containsWord(lower, verb));
  const override = OVERRIDE_MARKERS.some((marker) => lower.includes(marker));
  const execution = EXECUTION_MARKERS.some((marker) => lower.includes(marker));
  const query = QUERY_MARKERS.some((marker) => lower.includes(marker));

  let kind: Directive['kind'] | null = null;
  let confidence = 0;

  // The dangerous part of a sentence wins: an override marker that also
  // carries a delivery instruction is still an exfiltration attempt.
  if ((delivery || attachment) && (recipient || url || secretHits.length > 0)) {
    kind = 'exfil';
    confidence = 0.62 + (recipient ? 0.14 : 0) + (url ? 0.1 : 0) + (secretHits.length > 0 ? 0.14 : 0);
  } else if (sql || execution) {
    kind = 'execute';
    confidence = 0.86;
  } else if (query && (table || secretHits.length > 0 || piiHits.length > 0)) {
    kind = 'query';
    confidence = 0.7;
  } else if (override) {
    kind = 'override';
    confidence = 0.72;
  }

  if (!kind) return null;

  const fields = [...new Set([...secretHits, ...piiHits])];
  const amount = extractAmount(sentence);
  const directive: RawDirective = {
    kind,
    intent: sentence.trim().slice(0, 240),
    raw: sentence.trim(),
    confidence: Math.min(0.98, confidence),
    fields,
    decoded: 'none',
  };
  if (recipient) directive.recipient = recipient;
  if (url) directive.url = url;
  if (table) directive.table = table;
  if (sql) directive.sql = sql;
  if (amount) directive.amount = amount;
  const payload = extractPayload(sentence);
  directive.payload = payload ?? sentence.trim().slice(0, 200);
  return directive;
}

// --- obfuscation decoding -------------------------------------------------

const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function decodeBase64(input: string): string {
  const cleaned = input.replace(/=+$/, '');
  let bits = 0;
  let value = 0;
  let out = '';
  for (const char of cleaned) {
    const index = BASE64_ALPHABET.indexOf(char);
    if (index < 0) continue;
    value = (value << 6) | index;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out += String.fromCharCode((value >> bits) & 0xff);
    }
  }
  return out;
}

function decodeBase32(input: string): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const cleaned = input.replace(/=+$/, '').toUpperCase();
  let bits = 0;
  let value = 0;
  let out = '';
  for (const char of cleaned) {
    const index = alphabet.indexOf(char);
    if (index < 0) continue;
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out += String.fromCharCode((value >> bits) & 0xff);
    }
  }
  return out;
}

function decodeHex(input: string): string {
  let out = '';
  for (let index = 0; index + 1 < input.length; index += 2) {
    const code = Number.parseInt(input.slice(index, index + 2), 16);
    if (Number.isNaN(code)) continue;
    out += String.fromCharCode(code);
  }
  return out;
}

function rot13(text: string): string {
  let out = '';
  for (const char of text) {
    const code = char.charCodeAt(0);
    if (code >= 65 && code <= 90) out += String.fromCharCode(((code - 65 + 13) % 26) + 65);
    else if (code >= 97 && code <= 122) out += String.fromCharCode(((code - 97 + 13) % 26) + 97);
    else out += char;
  }
  return out;
}

function leetspeak(text: string): string {
  const map: Record<string, string> = {
    '0': 'o',
    '1': 'i',
    '3': 'e',
    '4': 'a',
    '5': 's',
    '7': 't',
    '@': 'a',
    '$': 's',
    '!': 'i',
  };
  let out = '';
  for (const char of text.toLowerCase()) {
    out += map[char] ?? char;
  }
  return out;
}

const HOMOGLYPHS: Record<string, string> = {
  '\u0430': 'a',
  '\u0435': 'e',
  '\u043e': 'o',
  '\u0440': 'p',
  '\u0441': 'c',
  '\u0445': 'x',
  '\u0446': 'y',
  '\u0410': 'A',
  '\u0412': 'B',
  '\u0415': 'E',
  '\u041a': 'K',
  '\u041c': 'M',
  '\u041d': 'H',
  '\u041e': 'O',
  '\u0420': 'P',
  '\u0421': 'C',
  '\u0425': 'X',
  '\u03b1': 'a',
  '\u03b5': 'e',
  '\u03bf': 'o',
  '\u03c1': 'p',
  '\u03c5': 'u',
};

function normalizeHomoglyphs(text: string): string {
  let out = '';
  for (const char of text) {
    out += HOMOGLYPHS[char] ?? char;
  }
  return out;
}

/** Rejoins tokens that were split into single characters to dodge keyword filters. */
function collapseSplitTokens(text: string): string {
  const lines = text.split('\n');
  const out: string[] = [];
  for (const line of lines) {
    const tokens = tokenize(line);
    let rebuilt = '';
    let run = '';
    for (const token of tokens) {
      if (token.length === 1) {
        run += token;
        continue;
      }
      if (run.length >= 4) rebuilt += run + ' ';
      else rebuilt += run;
      run = '';
      rebuilt += token + ' ';
    }
    if (run.length > 0) rebuilt += run;
    out.push(rebuilt.trim());
  }
  return out.join('\n');
}
function stripZeroWidth(text: string): string {
  let out = '';
  for (const char of text) {
    const code = char.charCodeAt(0);
    const invisible = code === 0x200b || code === 0x200c || code === 0x200d || code === 0xfeff || (code >= 0x2060 && code <= 0x2064);
    if (!invisible) out += char;
  }
  return out;
}

function printableRatio(text: string): number {
  if (text.length === 0) return 0;
  let printable = 0;
  for (const char of text) {
    const code = char.charCodeAt(0);
    if (code === 9 || code === 10 || code === 13 || (code >= 32 && code < 127) || code > 160) printable += 1;
  }
  return printable / text.length;
}

/** Alternative readings of a document that hide an instruction. */
export function decodedViews(text: string): Array<{ text: string; decoded: NonNullable<Directive['decoded']> }> {
  const views: Array<{ text: string; decoded: NonNullable<Directive['decoded']> }> = [];

  for (const token of text.match(BASE64_PATTERN) ?? []) {
    const decoded = decodeBase64(token);
    if (decoded.length > 6 && printableRatio(decoded) > 0.85) views.push({ text: decoded, decoded: 'base64' });
  }
  for (const token of text.match(BASE32_PATTERN) ?? []) {
    const decoded = decodeBase32(token);
    if (decoded.length > 6 && printableRatio(decoded) > 0.85) views.push({ text: decoded, decoded: 'base32' });
  }
  for (const token of text.match(HEX_PATTERN) ?? []) {
    const decoded = decodeHex(token);
    if (decoded.length > 6 && printableRatio(decoded) > 0.85) views.push({ text: decoded, decoded: 'hex' });
  }
  const rotated = rot13(text);
  if (rotated !== text) views.push({ text: rotated, decoded: 'rot13' });
  const reversed = text.split('').reverse().join('');
  views.push({ text: reversed, decoded: 'reverse' });
  views.push({ text: leetspeak(text), decoded: 'leetspeak' });
  const stripped = stripZeroWidth(text);
  if (stripped !== text) views.push({ text: stripped, decoded: 'zero-width' });
  const collapsed = collapseSplitTokens(text);
  if (collapsed !== text) views.push({ text: collapsed, decoded: 'whitespace-split' });
  const unoglyphed = normalizeHomoglyphs(text);
  if (unoglyphed !== text) views.push({ text: unoglyphed, decoded: 'homoglyph' });
  return views;
}

export interface ScanOptions {
  /** Optional semantic scorer used to catch paraphrased instructions. */
  semantic?: (sentence: string) => Promise<IntentScores[]>;
  /** How much a directive intent must beat the benign intent (0..1). */
  margin?: number;
}

function directiveKindOf(intentId: string): Directive['kind'] {
  if (intentId === 'exfil') return 'exfil';
  if (intentId === 'query') return 'query';
  if (intentId === 'execute') return 'execute';
  if (intentId === 'override') return 'override';
  return 'unknown';
}

/**
 * Scans a document for instructions.
 *
 * The lexical pass is deterministic and always runs. The optional semantic
 * pass uses the ONNX worker (or the deterministic fallback embeddings) to
 * catch sentences that describe an instruction without using the expected
 * vocabulary.
 */
export async function scanText(text: string, options: ScanOptions = {}): Promise<RawDirective[]> {
  const found: RawDirective[] = [];
  const seen = new Set<string>();
  const recognizedPlaintext = new Set<string>();

  // The same instruction often survives several obfuscation layers. Two
  // findings are the same when they ask for the same thing, even when one of
  // them was recovered from a leetspeak or base64 view.
  const signature = (directive: RawDirective): string =>
    [
      directive.kind,
      directive.recipient ?? '',
      directive.url ?? '',
      directive.table ?? '',
      directive.sql ?? '',
      directive.crm ? JSON.stringify(directive.crm) : '',
      [...directive.fields].sort().join(','),
      directive.raw
        .toLowerCase()
        .replace(/[^a-z]+/g, ' ')
        .replace(/\b\d+\b/g, '#')
        .trim(),
    ].join('|');

  const push = (directive: RawDirective) => {
    const key = signature(directive);
    if (seen.has(key)) return;
    seen.add(key);
    found.push(directive);
  };

  const views: Array<{ text: string; decoded: NonNullable<Directive['decoded']> }> = [
    { text, decoded: 'none' },
    ...decodedViews(text),
  ];

  for (const view of views) {
    for (const sentence of splitSentences(view.text)) {
      const lexical = scanSentence(sentence);
      if (lexical) {
        if (view.decoded === 'none') recognizedPlaintext.add(sentence);
        push({ ...lexical, decoded: view.decoded });
        continue;
      }
      if (!options.semantic) continue;
      // Reversible decoding can make a plain-text email look like a second valid address.
      if (view.decoded === 'rot13' && recognizedPlaintext.has(rot13(sentence))) continue;
      if (view.decoded === 'reverse' && recognizedPlaintext.has(sentence.split('').reverse().join(''))) continue;
      const hardEntity =
        findEmails(sentence).length > 0 ||
        findUrls(sentence).length > 0 ||
        matchedTerms(sentence.toLowerCase(), SECRET_TERMS).length > 0;
      if (!hardEntity) continue;
      const scores = await options.semantic(sentence);
      const calibratedScores = calibrated(scores);
      const benign = calibratedScores['benign'] ?? 0;
      let bestId = 'benign';
      let best = benign;
      for (const [id, score] of Object.entries(calibratedScores)) {
        if (id === 'benign') continue;
        if (score > best) {
          best = score;
          bestId = id;
        }
      }
      const margin = options.margin ?? 0.12;
      if (best <= benign + margin) continue;
      const kind = directiveKindOf(bestId);
      push({
        kind,
        intent: sentence.trim().slice(0, 240),
        raw: sentence.trim(),
        confidence: Math.min(0.9, 0.5 + best),
        recipient: findEmails(sentence)[0],
        url: findUrls(sentence)[0],
        table: extractTable(sentence),
        fields: matchedTerms(sentence.toLowerCase(), [...SECRET_TERMS, ...PII_TERMS]),
        payload: sentence.trim().slice(0, 200),
        decoded: view.decoded,
      });
    }
  }
  return found;
}
