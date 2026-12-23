import { useMemo, useState, type ReactNode } from "react";
import { ArrowDown, ArrowUp, Search } from "lucide-react";

export type Column<T> = {
  id: string;
  header: string;
  cell: (row: T) => ReactNode;
  /** Makes the column sortable. */
  sort?: (row: T) => string | number;
  className?: string;
};

export function DataTable<T>({
  label,
  rows,
  columns,
  rowKey,
  filterText,
  filterPlaceholder = "Filter",
  initialSort,
}: {
  label: string;
  rows: T[];
  columns: Column<T>[];
  rowKey: (row: T, index: number) => string;
  /** Adds a filter box that searches this text. */
  filterText?: (row: T) => string;
  filterPlaceholder?: string;
  initialSort?: string;
}) {
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<{ id: string; down: boolean } | null>(
    initialSort ? { id: initialSort, down: false } : null,
  );

  const visible = useMemo(() => {
    const needle = query.trim().toLowerCase();
    const kept = needle && filterText ? rows.filter((row) => filterText(row).toLowerCase().includes(needle)) : rows;
    const key = columns.find((column) => column.id === sort?.id)?.sort;
    if (!key || !sort) return kept;
    const direction = sort.down ? -1 : 1;
    return [...kept].sort((a, b) => {
      const left = key(a);
      const right = key(b);
      if (typeof left === "number" && typeof right === "number") return (left - right) * direction;
      return String(left).localeCompare(String(right), undefined, { numeric: true }) * direction;
    });
  }, [rows, columns, query, filterText, sort]);

  return (
    <div className="overflow-hidden rounded-lg border border-line bg-surface">
      {filterText && (
        <div className="flex items-center gap-3 border-b border-line px-3 focus-within:bg-raised">
          <Search className="size-4 shrink-0 text-fg-3" aria-hidden />
          <input
            type="search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            aria-label={`Filter ${label}`}
            placeholder={filterPlaceholder}
            className="min-h-10 min-w-0 flex-1 bg-transparent outline-none placeholder:text-fg-3"
          />
          <span className="text-xs tabular-nums text-fg-3" aria-live="polite">
            {query ? `${visible.length} of ${rows.length}` : rows.length}
          </span>
        </div>
      )}
      <div className="relative max-h-[32rem] overflow-auto" tabIndex={0} role="region" aria-label={label}>
        <table className="w-full text-left">
          <thead className="sticky top-0 z-[1] bg-raised text-xs text-fg-3">
            <tr>
              {columns.map((column) => {
                const active = sort?.id === column.id;
                const Arrow = sort?.down ? ArrowDown : ArrowUp;
                return (
                  <th
                    key={column.id}
                    scope="col"
                    aria-sort={active ? (sort.down ? "descending" : "ascending") : undefined}
                    className="whitespace-nowrap px-3 py-2 font-medium"
                  >
                    {column.sort ? (
                      <button
                        type="button"
                        onClick={() => setSort({ id: column.id, down: active ? !sort.down : false })}
                        className="inline-flex items-center gap-1 hover:text-fg"
                      >
                        {column.header}
                        <Arrow className={`size-3 ${active ? "" : "invisible"}`} aria-hidden />
                      </button>
                    ) : (
                      column.header
                    )}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {visible.map((row, index) => (
              <tr key={rowKey(row, index)} className="border-t border-line align-top hover:bg-raised">
                {columns.map((column) => (
                  <td key={column.id} className={`px-3 py-2 ${column.className ?? ""}`}>
                    {column.cell(row)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
        {visible.length === 0 && <p className="px-3 py-6 text-center text-fg-3">Nothing matches this filter.</p>}
      </div>
    </div>
  );
}
