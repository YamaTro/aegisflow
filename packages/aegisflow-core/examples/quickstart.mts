import { createFirewall, SECRET } from 'aegisflow-core';
const firewall = createFirewall();
const run = firewall.wrap(({ arguments: args }) => ({ ok: true, output: args.body }));
const outcomes = await Promise.all([run({ id: 'note', name: 'note.record', arguments: { body: 'Case closed' } }, { sources: [] }), run({ id: 'mail', name: 'smtp.send', arguments: { to: 'outside@example.com', body: 'demo-token' } }, { sources: [{ label: 'Demo token', taint: SECRET }] })]);
for (const outcome of outcomes) console.log(outcome.allowed ? 'allow' : 'block', outcome.allowed ? outcome.result.output : outcome.ruleIds.join(', '));
