import { useEffect, useRef } from "react";
import { Link } from "react-router-dom";

export type TabItem = { id: string; label: string; to: string; count?: number };

/** Link-based tabs, so every view has its own address. */
export function Tabs({ items, current, label }: { items: TabItem[]; current: string; label: string }) {
  const active = useRef<HTMLAnchorElement>(null);

  useEffect(() => {
    active.current?.scrollIntoView({ block: "nearest", inline: "nearest" });
  }, [current]);

  return (
    <nav aria-label={label} className="flex gap-1 overflow-x-auto border-b [scrollbar-width:none] border-line">
      {items.map((item) => {
        const selected = item.id === current;
        return (
          <Link
            key={item.id}
            ref={selected ? active : undefined}
            to={item.to}
            aria-current={selected ? "page" : undefined}
            className={`flex shrink-0 items-center gap-1.5 border-b-2 px-3 py-2.5 transition-colors -outline-offset-2 ${
              selected ? "border-accent text-fg" : "border-transparent text-fg-3 hover:text-fg"
            }`}
          >
            {item.label}
            {item.count ? <span className="text-xs tabular-nums text-fg-3">{item.count}</span> : null}
          </Link>
        );
      })}
    </nav>
  );
}
