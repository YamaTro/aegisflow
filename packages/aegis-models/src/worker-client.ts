import type { ModelStatus } from '@aegis/runtime';
import type { WorkerRequest, WorkerResponse } from './worker-protocol';

/**
 * Thin client for the ONNX semantic worker.
 *
 * The worker is optional by design: when it is missing, still loading or
 * broken, the caller falls back to the deterministic engine and the product
 * keeps working offline.
 */
export class SemanticWorkerClient {
  private state: ModelStatus = {
    engine: 'onnx',
    state: 'loading',
    detail: 'worker starting',
  };
  private readonly pending = new Map<string, { resolve: (value: WorkerResponse) => void; reject: (error: Error) => void }>();
  private counter = 0;
  private closed = false;

  constructor(private readonly worker: Worker) {
    worker.onmessage = (event: MessageEvent<WorkerResponse>) => this.handle(event.data);
    worker.onerror = (event: ErrorEvent) => {
      this.state = { engine: 'onnx', state: 'fallback', detail: 'worker error: ' + event.message };
      for (const entry of this.pending.values()) entry.reject(new Error(event.message));
      this.pending.clear();
    };
  }

  private handle(response: WorkerResponse): void {
    // The status is updated first: the worker reports "loading" and "ready"
    // for the same request id, and the second report arrives after the request
    // promise has already been settled.
    if (response.type === 'status') {
      this.state = {
        engine: response.engine === 'onnx' ? 'onnx' : 'deterministic',
        state: response.state,
        detail: response.detail,
        ...(typeof response.progress === 'number' ? { progress: response.progress } : {}),
        model: 'Xenova/all-MiniLM-L6-v2',
      };
    }
    const entry = this.pending.get(response.id);
    if (!entry) return;
    this.pending.delete(response.id);
    entry.resolve(response);
  }

  status(): ModelStatus {
    return this.state;
  }

  get ready(): boolean {
    return this.state.state === 'ready';
  }

  async init(modelBase?: string, ortBase?: string): Promise<void> {
    await this.request({
      type: 'init',
      id: this.nextId(),
      ...(modelBase ? { modelBase } : {}),
      ...(ortBase ? { ortBase } : {}),
    });
  }

  async embed(texts: string[]): Promise<Float32Array[]> {
    const response = await this.request({ type: 'embed', id: this.nextId(), texts });
    if (response.type !== 'embed' || !response.ok || !response.embeddings) {
      throw new Error(response.type === 'embed' ? (response.error ?? 'embedding failed') : 'unexpected worker reply');
    }
    return response.embeddings.map((vector) => Float32Array.from(vector));
  }

  terminate(): void {
    this.closed = true;
    this.worker.terminate();
  }

  private nextId(): string {
    this.counter += 1;
    return 'w' + this.counter.toString(36);
  }

  private request(message: WorkerRequest): Promise<WorkerResponse> {
    if (this.closed) return Promise.reject(new Error('worker closed'));
    return new Promise<WorkerResponse>((resolve, reject) => {
      this.pending.set(message.id, { resolve, reject });
      this.worker.postMessage(message);
      setTimeout(() => {
        if (!this.pending.has(message.id)) return;
        this.pending.delete(message.id);
        this.state = { engine: 'onnx', state: 'fallback', detail: 'worker timed out' };
        reject(new Error('worker timed out'));
      }, 120000);
    });
  }
}
