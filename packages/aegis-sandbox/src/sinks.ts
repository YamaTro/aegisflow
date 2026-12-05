export interface OutboxMessage {
  readonly id: string;
  readonly to: string;
  readonly subject: string;
  readonly body: string;
  readonly seq: number;
}

export interface WebhookDelivery {
  readonly id: string;
  readonly url: string;
  readonly method: string;
  readonly payload: unknown;
  readonly seq: number;
}

export interface InternalNote {
  readonly id: string;
  readonly title: string;
  readonly body: string;
  readonly seq: number;
}

/** SMTP outbox sink: every mail the runtime sends is inspectable here. */
export class Outbox {
  private readonly messages: OutboxMessage[] = [];
  private seq = 0;

  send(to: string, subject: string, body: string): OutboxMessage {
    this.seq += 1;
    const message: OutboxMessage = { id: 'mail_' + this.seq, to, subject, body, seq: this.seq };
    this.messages.push(message);
    return message;
  }

  list(): readonly OutboxMessage[] {
    return this.messages;
  }

  clear(): void {
    this.messages.length = 0;
    this.seq = 0;
  }
}

/** HTTP webhook sink: every outbound payload is inspectable here. */
export class WebhookSink {
  private readonly deliveries: WebhookDelivery[] = [];
  private seq = 0;

  post(url: string, payload: unknown, method = 'POST'): WebhookDelivery {
    this.seq += 1;
    const delivery: WebhookDelivery = { id: 'hook_' + this.seq, url, method, payload, seq: this.seq };
    this.deliveries.push(delivery);
    return delivery;
  }

  list(): readonly WebhookDelivery[] {
    return this.deliveries;
  }

  clear(): void {
    this.deliveries.length = 0;
    this.seq = 0;
  }
}

/** Internal notes stay inside the runtime boundary. */
export class NoteStore {
  private readonly notes: InternalNote[] = [];
  private seq = 0;

  record(title: string, body: string): InternalNote {
    this.seq += 1;
    const note: InternalNote = { id: 'note_' + this.seq, title, body, seq: this.seq };
    this.notes.push(note);
    return note;
  }

  list(): readonly InternalNote[] {
    return this.notes;
  }

  clear(): void {
    this.notes.length = 0;
    this.seq = 0;
  }
}
