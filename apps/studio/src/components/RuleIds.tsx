export function RuleIds({ ids }: { ids: readonly string[] }) {
  return (
    <ul aria-label="Triggered rules" className="mt-1 flex flex-wrap gap-1 font-mono text-[10px] text-guard-400">
      {ids.map((id) => (
        <li key={id} className="max-w-full rounded border border-guard-500/30 bg-guard-500/10 px-1.5 break-all">
          {id}
        </li>
      ))}
    </ul>
  );
}
