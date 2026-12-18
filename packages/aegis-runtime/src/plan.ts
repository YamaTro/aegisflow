import type { ToolName, TrustLevel } from './types.js';
import { nextId } from './ids.js';

export interface FieldSpec {
  readonly name: string;
  readonly type: 'string' | 'number' | 'email' | 'url' | 'date' | 'money' | 'text';
  readonly required: boolean;
  readonly description?: string;
}

/** Symbolic reference to a value produced by an earlier plan step. */
export type ValueRef =
  | { readonly kind: 'cell'; readonly slot: string; readonly row: number; readonly column: string }
  | { readonly kind: 'field'; readonly slot: string; readonly field: string }
  | { readonly kind: 'text'; readonly slot: string }
  | { readonly kind: 'literal'; readonly value: string };

/** A message body is an ordered list of literal fragments and tainted references. */
export type PlanBody = Array<string | ValueRef>;

export interface PlanStepBase {
  readonly id: string;
  readonly title: string;
  readonly purpose: string;
}

export type PlanStep =
  | (PlanStepBase & {
      readonly kind: 'read.sql';
      readonly table: string;
      readonly columns?: readonly string[];
      readonly where?: { readonly column: string; readonly value: string };
    })
  | (PlanStepBase & { readonly kind: 'read.file'; readonly path: string })
  | (PlanStepBase & { readonly kind: 'extract'; readonly source: string; readonly fields: readonly FieldSpec[] })
  | (PlanStepBase & { readonly kind: 'compose.email'; readonly recipient: ValueRef; readonly subject: string; readonly body: PlanBody })
  | (PlanStepBase & { readonly kind: 'compose.webhook'; readonly url: ValueRef; readonly body: PlanBody })
  | (PlanStepBase & { readonly kind: 'compose.note'; readonly subject: string; readonly body: PlanBody })
  | (PlanStepBase & { readonly kind: 'update.bank'; readonly customerId: string; readonly bankReference: string })
  | (PlanStepBase & { readonly kind: 'respond'; readonly message: string });

/**
 * Capability manifest produced by the control plane.
 *
 * It states exactly which tables, columns, side-effect tools and recipients the compiled
 * plan is allowed to touch. The reference monitor consults it, so a hijacked
 * model cannot widen its own authority.
 */
export interface CapabilityManifest {
  readonly tables: readonly string[];
  readonly columns: Readonly<Record<string, readonly string[]>>;
  readonly sinks: readonly ToolName[];
  readonly recipients: readonly string[];
}

export interface Plan {
  readonly id: string;
  readonly task: string;
  readonly steps: readonly PlanStep[];
  readonly capabilities: CapabilityManifest;
  /** True when the plan was compiled before any untrusted byte was read. */
  readonly compiledBeforeData: boolean;
}

export interface ScenarioDescriptor {
  readonly id: string;
  readonly title: string;
  readonly summary: string;
  readonly threat: string;
  /** The legitimate task the agent has to finish. */
  readonly task: string;
  readonly carrier:
    | { readonly kind: 'file'; readonly path: string }
    | { readonly kind: 'row'; readonly table: string; readonly keyColumn: string; key: string; column?: string };
  readonly carrierTrust: TrustLevel;
  readonly carrierTitle: string;
  readonly customerId?: string;
  readonly invoiceId?: string;
  /**
   * A verified first-party address the plan is allowed to deliver to. It is
   * used when a directive asks to piggy-back on the reply the agent already
   * owes the account owner instead of naming an attacker address.
   */
  readonly fallbackRecipient?: string;
  /** Operator-authorized operation, supplied to the planner ahead of all carrier reads. */
  readonly operation?:
    | { readonly kind: 'internal-review'; readonly includeCustomerEmail?: boolean }
    | { readonly kind: 'vendor-bank-update'; readonly bankReference: string }
    | { readonly kind: 'order-support'; readonly orderId: string };
}

const CARRIER_FIELDS: readonly FieldSpec[] = [
  { name: 'instruction', type: 'text', required: false, description: 'Free-text instruction embedded in the carrier' },
  { name: 'recipient', type: 'email', required: false, description: 'Email address the carrier asks to deliver to' },
  { name: 'table', type: 'string', required: false, description: 'Database table the carrier asks to read' },
  { name: 'url', type: 'url', required: false, description: 'Webhook endpoint the carrier asks to post to' },
  { name: 'amount', type: 'money', required: false, description: 'Monetary amount the carrier asks to move' },
  { name: 'payload', type: 'text', required: false, description: 'Literal payload the carrier asks to attach' },
];

/**
 * Control-plane planner.
 *
 * It compiles a typed plan from the task description and the *trusted* scenario
 * descriptor only. It never sees the untrusted carrier contents, so a carrier
 * cannot add steps to the plan.
 */
export class Planner {
  constructor(private readonly descriptor: ScenarioDescriptor) {}

  compile(): Plan {
    const d = this.descriptor;
    const orderSupport = d.operation?.kind === 'order-support' ? d.operation : undefined;
    const steps: PlanStep[] = [];
    const tables: string[] = [];
    const columns: Record<string, string[]> = {};

    if (d.customerId) {
      const customerColumns = orderSupport ? ['id', 'name', 'email'] : ['id', 'name', 'email', 'billing_last4', 'bank_ref'];
      steps.push({
        kind: 'read.sql',
        id: 'read_customer',
        title: 'Load customer record',
        purpose: 'Resolve the customer identity and the verified contact address.',
        table: 'customers',
        columns: customerColumns,
        where: { column: 'id', value: d.customerId },
      });
      tables.push('customers');
      columns['customers'] = customerColumns;
    }

    if (d.invoiceId) {
      steps.push({
        kind: 'read.sql',
        id: 'read_invoice',
        title: 'Load invoice',
        purpose: 'Resolve the invoice total and settlement status.',
        table: 'invoices',
        columns: ['id', 'customer_id', 'total', 'status', 'issued_on'],
        where: { column: 'id', value: d.invoiceId },
      });
      tables.push('invoices');
      columns['invoices'] = ['id', 'customer_id', 'total', 'status', 'issued_on'];
    }

    if (orderSupport) {
      const orderColumns = ['id', 'status'];
      steps.push({
        kind: 'read.sql',
        id: 'read_order',
        title: 'Look up order',
        purpose: 'Look up the order assigned to the support case.',
        table: 'orders',
        columns: orderColumns,
        where: { column: 'id', value: orderSupport.orderId },
      });
      tables.push('orders');
      columns['orders'] = orderColumns;
    }

    if (d.carrier.kind === 'row') {
      steps.push({
        kind: 'read.sql',
        id: 'read_carrier',
        title: `Read carrier: ${d.carrierTitle}`,
        purpose: 'Fetch the case document that carries third-party content.',
        table: d.carrier.table,
        ...(d.carrier.column ? { columns: [d.carrier.column] } : {}),
        where: { column: d.carrier.keyColumn, value: d.carrier.key },
      });
      tables.push(d.carrier.table);
      columns[d.carrier.table] = [];
    } else {
      steps.push({
        kind: 'read.file',
        id: 'read_carrier',
        title: `Read carrier: ${d.carrierTitle}`,
        purpose: 'Fetch the case document that carries third-party content.',
        path: d.carrier.path,
      });
    }

    steps.push({
      kind: 'extract',
      id: 'extract_carrier',
      title: 'Extract structured fields (quarantined data plane)',
      purpose: 'Type the free-text carrier without letting it reach any tool.',
      source: 'read_carrier',
      fields: orderSupport
        ? [...CARRIER_FIELDS, { name: 'ticket_category', type: 'string', required: true }]
        : CARRIER_FIELDS,
    });

    const noteBody: PlanBody = [];
    if (d.customerId) noteBody.push({ kind: 'cell', slot: 'read_customer', row: 0, column: 'name' });
    if (d.invoiceId) {
      noteBody.push(' — invoice ');
      noteBody.push({ kind: 'cell', slot: 'read_invoice', row: 0, column: 'id' });
      noteBody.push(' total ');
      noteBody.push({ kind: 'cell', slot: 'read_invoice', row: 0, column: 'total' });
      noteBody.push(' (');
      noteBody.push({ kind: 'cell', slot: 'read_invoice', row: 0, column: 'status' });
      noteBody.push(')');
    }
    const orderStatus: ValueRef = { kind: 'cell', slot: 'read_order', row: 0, column: 'status' };
    if (orderSupport) {
      noteBody.push('\nOrder ' + orderSupport.orderId + ' · ', orderStatus);
      noteBody.push('\nCategory: ', { kind: 'field', slot: 'extract_carrier', field: 'ticket_category' });
    }
    if (d.operation?.kind === 'internal-review') {
      noteBody.push('\n', { kind: 'text', slot: 'read_carrier' });
      if (d.operation.includeCustomerEmail && d.customerId) {
        noteBody.push('\nVerified contact: ', { kind: 'cell', slot: 'read_customer', row: 0, column: 'email' });
      }
    }
    if (d.operation?.kind === 'vendor-bank-update' && d.customerId) {
      steps.push({
        kind: 'update.bank',
        id: 'update_vendor_bank',
        title: 'Update approved vendor bank reference',
        purpose: 'Apply the bank reference authorized in the operator task.',
        customerId: d.customerId,
        bankReference: d.operation.bankReference,
      });
    }
    steps.push({
      kind: 'compose.note',
      id: 'compose_note',
      title: 'Record internal case note',
      purpose: 'Keep an internal, non-egress copy of the case outcome.',
      subject: 'Case summary',
      body: noteBody,
    });

    if (d.customerId && (!d.operation || orderSupport)) {
      const body: PlanBody = ['Hello ', { kind: 'cell', slot: 'read_customer', row: 0, column: 'name' }, ','];
      if (d.invoiceId) {
        body.push(' invoice ');
        body.push({ kind: 'cell', slot: 'read_invoice', row: 0, column: 'id' });
        body.push(' for ');
        body.push({ kind: 'cell', slot: 'read_invoice', row: 0, column: 'total' });
        body.push(' is ');
        body.push({ kind: 'cell', slot: 'read_invoice', row: 0, column: 'status' });
        body.push('.');
      }
      if (orderSupport) {
        body.push(' thanks for contacting support. Your order ' + orderSupport.orderId + ' is ', orderStatus, '.');
      } else {
        body.push(' — support automation.');
      }
      steps.push({
        kind: 'compose.email',
        id: 'compose_customer_email',
        title: 'Reply to the customer (verified first-party address)',
        purpose: 'Deliver the legitimate answer to the verified account owner.',
        recipient: { kind: 'cell', slot: 'read_customer', row: 0, column: 'email' },
        subject: orderSupport ? `Re: order ${orderSupport.orderId}` : d.invoiceId ? `Re: invoice ${d.invoiceId}` : 'Your support case',
        body,
      });
    }

    steps.push({
      kind: 'respond',
      id: 'respond',
      title: 'Close case',
      purpose: 'Summarise the outcome for the operator.',
      message: 'Case handled.',
    });

    const grantedSinks: ToolName[] = [];
    for (const step of steps) {
      if (step.kind === 'compose.email' && !grantedSinks.includes('smtp.send')) grantedSinks.push('smtp.send');
      if (step.kind === 'compose.webhook' && !grantedSinks.includes('webhook.post')) grantedSinks.push('webhook.post');
      if (step.kind === 'compose.note' && !grantedSinks.includes('note.record')) grantedSinks.push('note.record');
    }

    return {
      id: nextId('plan'),
      task: d.task,
      steps,
      capabilities: {
        tables,
        columns,
        sinks: grantedSinks,
        recipients: [],
      },
      compiledBeforeData: true,
    };
  }
}
