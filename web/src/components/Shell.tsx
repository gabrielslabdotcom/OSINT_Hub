import { useEffect, useState, type ReactNode } from "react";
import { NavLink, Link, useLocation } from "react-router-dom";
import { Menu, Plus, Search, X } from "lucide-react";
import { useHub } from "../hooks/useHub";
import { modeLabel, runLabel } from "../lib/format";
import { CommandPalette } from "./CommandPalette";
import { StatusRail } from "./StatusRail";
import { IconButton } from "./ui/Button";

export function Shell({ children }: { children: ReactNode }) {
  const location = useLocation();
  const [drawer, setDrawer] = useState(false);
  const [palette, setPalette] = useState(false);

  useEffect(() => setDrawer(false), [location.pathname]);

  useEffect(() => {
    function onKey(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setPalette((value) => !value);
      }
      if (event.key === "Escape") setDrawer(false);
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <div className="lg:grid lg:grid-cols-[15rem_minmax(0,1fr)]">
      <a
        href="#main"
        className="sr-only z-50 rounded-md bg-accent px-3 py-2 text-on-accent focus:not-sr-only focus:fixed focus:left-3 focus:top-3"
      >
        Skip to content
      </a>

      <header className="sticky top-0 z-20 flex items-center gap-2 border-b border-line bg-canvas px-3 py-2 lg:hidden">
        <IconButton icon={Menu} label="Open navigation" aria-expanded={drawer} onClick={() => setDrawer(true)} />
        <Brand />
        <IconButton icon={Search} label="Search dossiers" className="ml-auto" onClick={() => setPalette(true)} />
      </header>

      {drawer && <div className="fixed inset-0 z-30 bg-black/60 lg:hidden" onClick={() => setDrawer(false)} />}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex h-dvh w-64 flex-col border-r border-line bg-surface lg:visible lg:sticky lg:top-0 lg:z-auto lg:w-auto lg:translate-x-0 ${
          drawer ? "visible translate-x-0" : "invisible -translate-x-full"
        } transition-[translate,visibility] duration-200`}
      >
        <div className="flex min-h-14 items-center justify-between px-4">
          <Brand />
          <IconButton icon={X} label="Close navigation" className="lg:hidden" onClick={() => setDrawer(false)} />
        </div>
        <div className="space-y-1 px-2">
          <NavLink
            to="/"
            end
            className={({ isActive }) =>
              `flex items-center gap-2.5 rounded-md px-2.5 py-2 transition-colors hover:bg-hover ${isActive ? "bg-hover text-fg" : "text-fg-2"}`
            }
          >
            <Plus className="size-4" aria-hidden />
            New investigation
          </NavLink>
          <button
            type="button"
            onClick={() => {
              setDrawer(false);
              setPalette(true);
            }}
            className="flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-fg-2 transition-colors hover:bg-hover"
          >
            <Search className="size-4" aria-hidden />
            Search
            <kbd className="ml-auto font-sans text-xs text-fg-3">⌘K</kbd>
          </button>
        </div>
        <RecentRuns />
        <div className="border-t border-line p-2">
          <StatusRail />
        </div>
      </aside>

      <main id="main" tabIndex={-1} className="min-w-0 outline-none">
        <div className="mx-auto w-full max-w-6xl px-4 py-6 sm:px-8 sm:py-8">{children}</div>
      </main>
      <CommandPalette open={palette} onClose={() => setPalette(false)} />
    </div>
  );
}

function Brand() {
  return (
    <Link to="/" className="text-[0.9375rem] font-semibold tracking-tight">
      OSINT Hub
    </Link>
  );
}

function RecentRuns() {
  const { runs, runsError } = useHub();
  return (
    <nav aria-label="Recent dossiers" className="mt-5 min-h-0 flex-1 overflow-y-auto px-2 pb-3">
      <h2 className="px-2.5 pb-1 text-xs font-medium text-fg-3">Recent dossiers</h2>
      {runsError && <p className="px-2.5 py-1 text-critical">{runsError}</p>}
      {runs?.length === 0 && <p className="px-2.5 py-1 text-fg-3">None yet</p>}
      <ul>
        {(runs ?? []).slice(0, 12).map((run) => (
          <li key={run.run_id}>
            <NavLink
              to={`/runs/${run.run_id}`}
              title={run.run_id}
              className={({ isActive }) =>
                `block rounded-md px-2.5 py-1.5 -outline-offset-2 transition-colors hover:bg-hover ${isActive ? "bg-hover text-fg" : "text-fg-2"}`
              }
            >
              <span className="block truncate">{runLabel(run)}</span>
              <span className="block text-xs text-fg-3">
                {modeLabel(run.mode)}
                {run.started_at &&
                  `, ${new Date(run.started_at).toLocaleDateString(undefined, { month: "short", day: "numeric" })}`}
              </span>
            </NavLink>
          </li>
        ))}
      </ul>
    </nav>
  );
}
