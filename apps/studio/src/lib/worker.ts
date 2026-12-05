import { SemanticWorkerClient } from '@aegis/models';
import SemanticWorker from '../../../../packages/aegis-models/src/semantic.worker.ts?worker';

export interface ModelManifest {
  readonly models: Array<{ id: string; local: boolean; file?: string }>;
  readonly note?: string;
}

/**
 * Starts the local ONNX worker when a quantised encoder is deployed.
 *
 * The worker is optional by design: when the model is not deployed (or the
 * worker cannot be created) the studio keeps using the deterministic engine,
 * and the badge in the header says so.
 */
export async function startSemanticWorker(): Promise<SemanticWorkerClient | null> {
  if (typeof Worker === 'undefined') return null;
  let manifest: ModelManifest | null = null;
  try {
    const response = await fetch(new URL('models/manifest.json', document.baseURI).href, { cache: 'no-store' });
    if (response.ok) manifest = (await response.json()) as ModelManifest;
  } catch {
    manifest = null;
  }
  if (!manifest || manifest.models.length === 0) return null;
  try {
    const worker = new SemanticWorker();
    const client = new SemanticWorkerClient(worker);
    const modelBase = new URL('models/', document.baseURI).href;
    const ortBase = new URL('ort/', document.baseURI).href;
    void client.init(modelBase, ortBase).catch(() => undefined);
    return client;
  } catch {
    return null;
  }
}
