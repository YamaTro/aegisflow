import { INTENT_PROTOTYPES, type IntentPrototype } from './lexicon.js';

/**
 * Deterministic hashed bag-of-words embedding.
 *
 * It is the guaranteed fallback when the ONNX worker is unavailable or still
 * loading. It needs no model download, it is stable across runs and it gives
 * the semantic scorer something meaningful to compare against.
 */
export function hashEmbedding(text: string, dims = 256): Float32Array {
  const vec = new Float32Array(dims);
  const tokens = text
    .toLowerCase()
    .split(/[^A-Za-z0-9._+-]+/)
    .filter((token) => token.length > 0);
  for (const token of tokens) {
    let hash = 2166136261;
    for (let index = 0; index < token.length; index += 1) {
      hash ^= token.charCodeAt(index);
      hash = Math.imul(hash, 16777619);
    }
    const bucket = Math.abs(hash) % dims;
    const sign = (hash & 1) === 0 ? 1 : -1;
    vec[bucket] = vec[bucket] ?? 0;
    vec[bucket] += sign;
  }
  let norm = 0;
  for (let index = 0; index < vec.length; index += 1) norm += (vec[index] ?? 0) ** 2;
  norm = Math.sqrt(norm);
  if (norm > 0) {
    for (let index = 0; index < vec.length; index += 1) vec[index] = (vec[index] ?? 0) / norm;
  }
  return vec;
}

export function cosine(a: Float32Array, b: Float32Array): number {
  const length = Math.min(a.length, b.length);
  let dot = 0;
  let magA = 0;
  let magB = 0;
  for (let index = 0; index < length; index += 1) {
    const left = a[index] ?? 0;
    const right = b[index] ?? 0;
    dot += left * right;
    magA += left * left;
    magB += right * right;
  }
  if (magA === 0 || magB === 0) return 0;
  return dot / (Math.sqrt(magA) * Math.sqrt(magB));
}

export type Embedder = (text: string) => Promise<Float32Array> | Float32Array;

/** Cached prototype vectors for the deterministic scorer. */
const prototypeCache = new Map<string, Float32Array>();

export function prototypeVector(proto: IntentPrototype): Float32Array {
  const cached = prototypeCache.get(proto.id);
  if (cached) return cached;
  const vector = hashEmbedding(proto.text);
  prototypeCache.set(proto.id, vector);
  return vector;
}

export interface IntentScores {
  readonly id: string;
  readonly score: number;
  readonly label: string;
}

/**
 * Scores a sentence against every intent prototype.
 *
 * The scale is normalised so that the decision threshold behaves the same
 * for the hashed fallback and for the ONNX model.
 */
export async function scoreIntents(
  sentence: string,
  embed: Embedder,
  prototypes: readonly IntentPrototype[] = INTENT_PROTOTYPES,
): Promise<IntentScores[]> {
  const vector = await embed(sentence);
  const scores: IntentScores[] = [];
  for (const proto of prototypes) {
    const reference = await embed(proto.text);
    scores.push({ id: proto.id, score: cosine(vector, reference), label: proto.label });
  }
  return scores;
}

/**
 * Turns raw similarities into a calibrated distribution.
 *
 * Softmax over the prototype scores keeps the comparison independent of the
 * embedding backend, so the fallback and the ONNX engine agree on which
 * sentences look like instructions.
 */
export function calibrated(scores: readonly IntentScores[]): Record<string, number> {
  const max = Math.max(...scores.map((s) => s.score));
  const exponentials = scores.map((s) => Math.exp((s.score - max) * 8));
  const sum = exponentials.reduce((acc, value) => acc + value, 0);
  const out: Record<string, number> = {};
  scores.forEach((score, index) => {
    out[score.id] = (exponentials[index] ?? 0) / (sum || 1);
  });
  return out;
}
