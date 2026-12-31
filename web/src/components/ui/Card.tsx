import type { ReactNode } from "react";

/** A sheet of evidence, hung from a ruled line. */
export function Card({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <div className={`border-b border-t-2 border-b-line border-t-fg ${className}`}>{children}</div>;
}

/** A titled block of evidence. Use one per kind of finding. */
export function Section({
  title,
  count,
  description,
  actions,
  children,
}: {
  title: string;
  count?: number;
  description?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section>
      <div className="mb-2.5 flex flex-wrap items-baseline justify-between gap-x-4 gap-y-2">
        <div>
          <h2 className="type-heading">
            {title}
            {count != null && <span className="ml-2 font-normal tabular-nums text-fg-3">{count}</span>}
          </h2>
          {description && <p className="mt-0.5 max-w-[75ch] text-fg-3">{description}</p>}
        </div>
        {actions}
      </div>
      {children}
    </section>
  );
}
