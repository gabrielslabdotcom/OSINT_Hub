import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { FileSearch, Plus, Search } from "lucide-react";
import { useHub } from "../hooks/useHub";
import { formatDateTime, runLabel } from "../lib/format";
import { Modal } from "./ui/Modal";

export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  return (
    <Modal open={open} onClose={onClose} label="Search dossiers" className="mt-[14vh] max-w-xl">
      <Palette onClose={onClose} />
    </Modal>
  );
}

function Palette({ onClose }: { onClose: () => void }) {
  const navigate = useNavigate();
  const { runs, refreshRuns } = useHub();
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);

  useEffect(() => void refreshRuns(), [refreshRuns]);

  const options = useMemo(() => {
    const needle = query.trim().toLowerCase();
    const matches = (runs ?? [])
      .filter((run) => [run.run_id, run.domain, run.target_label].some((text) => text?.toLowerCase().includes(needle)))
      .slice(0, 8)
      .map((run) => ({
        id: run.run_id,
        label: runLabel(run),
        detail: formatDateTime(run.started_at),
        to: `/runs/${run.run_id}`,
        icon: FileSearch,
      }));
    const create = { id: "new", label: "New investigation", detail: "", to: "/", icon: Plus };
    return needle && !"new investigation".includes(needle) ? matches : [create, ...matches];
  }, [query, runs]);

  const current = Math.min(active, options.length - 1);

  function choose(to: string) {
    onClose();
    navigate(to);
  }

  function onKeyDown(event: React.KeyboardEvent) {
    if (!options.length) return;
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      const step = event.key === "ArrowDown" ? 1 : -1;
      setActive((current + step + options.length) % options.length);
    } else if (event.key === "Enter") {
      event.preventDefault();
      choose(options[current].to);
    }
  }

  return (
    <div>
      <div className="flex items-center gap-3 border-b border-line px-4">
        <Search className="size-4 shrink-0 text-fg-3" aria-hidden />
        <input
          autoFocus
          role="combobox"
          aria-expanded
          aria-controls="palette-options"
          aria-activedescendant={options.length ? `palette-${current}` : undefined}
          aria-label="Search dossiers"
          value={query}
          onChange={(event) => {
            setQuery(event.target.value);
            setActive(0);
          }}
          onKeyDown={onKeyDown}
          placeholder="Search by target or run ID"
          className="min-h-12 min-w-0 flex-1 bg-transparent outline-none placeholder:text-fg-3"
        />
      </div>
      <ul id="palette-options" role="listbox" aria-label="Results" className="max-h-80 overflow-y-auto p-2">
        {options.map((option, index) => (
          <li
            key={option.id}
            id={`palette-${index}`}
            role="option"
            aria-selected={index === current}
            onPointerMove={() => setActive(index)}
            onClick={() => choose(option.to)}
            className={`flex cursor-pointer items-center gap-3 rounded-md px-3 py-2 ${index === current ? "bg-hover" : ""}`}
          >
            <option.icon className="size-4 shrink-0 text-fg-3" aria-hidden />
            <span className="min-w-0 truncate">{option.label}</span>
            <span className="ml-auto shrink-0 text-xs text-fg-3">{option.detail}</span>
          </li>
        ))}
      </ul>
      {options.length === 0 && <p className="px-5 pb-5 pt-2 text-fg-3">No dossiers match “{query}”.</p>}
    </div>
  );
}
