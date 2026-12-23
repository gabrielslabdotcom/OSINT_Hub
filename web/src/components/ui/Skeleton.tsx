export function Skeleton({ label }: { label: string }) {
  return (
    <div role="status" className="space-y-4">
      <span className="sr-only">{label}</span>
      <div className="h-8 w-64 max-w-full animate-pulse rounded-md bg-raised" />
      <div className="h-24 animate-pulse rounded-lg bg-surface" />
      <div className="h-64 animate-pulse rounded-lg bg-surface" />
    </div>
  );
}
