import type { ModelStatus } from '@aegis/runtime';

export interface WorkerInitMessage {
  readonly type: 'init';
  readonly id: string;
  /** Base URL of the vendored model folder, when one is deployed. */
  readonly modelBase?: string;
  /** Base URL of the vendored onnxruntime-web loader, when one is deployed. */
  readonly ortBase?: string;
}

export interface WorkerEmbedMessage {
  readonly type: 'embed';
  readonly id: string;
  readonly texts: string[];
}

export type WorkerRequest = WorkerInitMessage | WorkerEmbedMessage;

export interface WorkerStatusResponse {
  readonly type: 'status';
  readonly id: string;
  readonly ok: boolean;
  readonly state: ModelStatus['state'];
  readonly engine: string;
  readonly detail: string;
  readonly progress?: number;
}

export interface WorkerEmbedResponse {
  readonly type: 'embed';
  readonly id: string;
  readonly ok: boolean;
  readonly embeddings?: number[][];
  readonly error?: string;
}

export type WorkerResponse = WorkerStatusResponse | WorkerEmbedResponse;

export const WORKER_MODEL_ID = 'Xenova/all-MiniLM-L6-v2';
