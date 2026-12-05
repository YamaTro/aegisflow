/// <reference lib="webworker" />
import { pipeline, env, type FeatureExtractionPipeline } from '@huggingface/transformers';
import type { WorkerRequest, WorkerResponse } from './worker-protocol';
import { WORKER_MODEL_ID } from './worker-protocol';

/**
 * ONNX semantic worker.
 *
 * It loads the quantised MiniLM sentence encoder lazily and answers embedding
 * requests. Every failure path answers with an error instead of throwing, so
 * the host can fall back to the deterministic engine.
 */

env.allowLocalModels = true;
env.allowRemoteModels = true;

let extractor: FeatureExtractionPipeline | null = null;
let loading: Promise<FeatureExtractionPipeline> | null = null;
let status = 'loading';
let detail = 'model not requested yet';
let progress = 0;

function post(response: WorkerResponse): void {
  (self as unknown as Worker).postMessage(response);
}

async function getExtractor(): Promise<FeatureExtractionPipeline> {
  if (extractor) return extractor;
  if (!loading) {
    loading = pipeline('feature-extraction', WORKER_MODEL_ID, {
      dtype: 'q8',
      progress_callback: (info: unknown) => {
        const payload = info as { status?: string; progress?: number; file?: string };
        if (payload.status === 'progress' && typeof payload.progress === 'number') {
          progress = payload.progress;
          detail = 'downloading ' + (payload.file ?? 'model');
        }
      },
    })
      .then((pipe) => {
        extractor = pipe;
        status = 'ready';
        detail = 'quantised MiniLM ready';
        return pipe;
      })
      .catch((error: unknown) => {
        loading = null;
        status = 'fallback';
        detail = 'model unavailable: ' + String(error);
        throw error;
      });
  }
  return loading;
}

self.onmessage = async (event: MessageEvent<WorkerRequest>) => {
  const message = event.data;
  try {
    if (message.type === 'init') {
      if (message.modelBase) {
        env.localModelPath = message.modelBase;
        // The studio only hands over a model base when the quantised encoder is
        // vendored next to the bundle, so the worker never needs the network.
        env.allowRemoteModels = false;
      }
      if (message.ortBase) {
        // onnxruntime-web fetches its loader module at runtime. Pointing it at
        // the copy published next to the bundle keeps the worker offline.
        const wasm = env.backends?.onnx?.wasm;
        if (wasm) wasm.wasmPaths = message.ortBase;
      }
      status = 'loading';
      detail = 'loading ' + WORKER_MODEL_ID;
      post({ type: 'status', id: message.id, ok: true, state: 'loading', engine: 'onnx', detail, progress });
      try {
        await getExtractor();
      } catch {
        post({ type: 'status', id: message.id, ok: false, state: 'fallback', engine: 'deterministic', detail });
        return;
      }
      post({ type: 'status', id: message.id, ok: true, state: 'ready', engine: 'onnx', detail: 'quantised MiniLM ready', progress: 100 });
      return;
    }
    if (message.type === 'embed') {
      const pipe = await getExtractor();
      const output = await pipe(message.texts, { pooling: 'mean', normalize: true });
      const data = output.data as Float32Array;
      const dims = output.dims as number[];
      const batch = dims[0] ?? message.texts.length;
      const size = dims[dims.length - 1] ?? data.length;
      const embeddings: number[][] = [];
      for (let row = 0; row < batch; row += 1) {
        const slice = Array.from(data.slice(row * size, (row + 1) * size));
        embeddings.push(slice);
      }
      post({ type: 'embed', id: message.id, ok: true, embeddings });
      return;
    }
  } catch (error) {
    if (message.type === 'embed') {
      post({ type: 'embed', id: message.id, ok: false, error: String(error) });
      return;
    }
    post({
      type: 'status',
      id: message.id,
      ok: false,
      state: 'fallback',
      engine: 'deterministic',
      detail: String(error),
    });
  }
};
