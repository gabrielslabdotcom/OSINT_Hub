import { useEffect, useRef } from "react";
import { Link } from "react-router-dom";

export type TabItem = { id: string; label: string; to: string; count?: number };

/** Dossier contents: a side index on wide screens, a scrolling row on narrow ones. Every view has its own address. */
export function Tabs({ items, current, label }: { items: TabItem[]; current: string; label: string }) {
  const active = useRef<HTMLAnchorElement>(null);

  useEffect(() => {
    active.current?.scrollIntoView({ block: "nearest", inline: "nearest" });
  }, [current]);

  return (
    <nav
      aria-label={label}
      className="flex overflow-x-auto border-b border-line [scrollbar-width:none] lg:sticky lg:top-24 lg:block lg:overflow-visible lg:border-0"
    >
      {items.map((item) => {
        const selected = item.id === current;
        return (
          <Link
            key={item.id}
            ref={selected ? active : undefined}
            to={item.to}
            aria-current={selected ? "page" : undefined}
            className={`relative flex shrink-0 items-baseline gap-1.5 px-3 py-2.5 -outline-offset-2 transition-colors lg:justify-between lg:border-b lg:border-line lg:py-2 lg:pl-5 lg:pr-0 ${
              selected ? "font-semibold text-fg" : "text-fg-2 hover:text-accent"
            }`}
          >
            {selected && (
              <span
                aria-hidden
                className="absolute inset-x-3 bottom-0 h-[3px] bg-amber lg:inset-x-auto lg:bottom-auto lg:left-0 lg:top-1/2 lg:size-2.5 lg:-translate-y-1/2 lg:rounded-full"
              />
            )}
            {item.label}
            {item.count ? <span className="font-normal tabular-nums text-fg-3">{item.count}</span> : null}
          </Link>
        );
      })}
    </nav>
  );
}
