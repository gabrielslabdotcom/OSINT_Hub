import { useEffect, useState, type ReactNode } from "react";
import { Link, NavLink } from "react-router-dom";
import { Plus, Search, Settings } from "lucide-react";
import { CommandPalette } from "./CommandPalette";

export function Shell({ children }: { children: ReactNode }) {
  const [palette, setPalette] = useState(false);

  useEffect(() => {
    function onKey(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setPalette((value) => !value);
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <>
      <a
        href="#main"
        className="sr-only z-50 bg-accent px-3 py-2 text-on-accent focus:not-sr-only focus:fixed focus:left-3 focus:top-3"
      >
        Skip to content
      </a>

      <header className="sticky top-0 z-20 border-b border-line bg-canvas">
        <div className="mx-auto flex h-18 max-w-7xl items-center gap-1 px-4 sm:gap-2 sm:px-8">
          <Link to="/" className="mr-auto flex items-center gap-3 text-lg font-[640] tracking-tight font-stretch-expanded">
            <img src="/logo.png" alt="" width={52} height={52} className="size-13" />
            <span className="whitespace-nowrap leading-tight max-[21rem]:sr-only">
              OSINT Hub{" "}
              <small className="block text-[0.8125rem] font-normal tracking-normal text-fg-2 font-stretch-normal">
                by Gabriel's Lab
              </small>
            </span>
          </Link>
          <button
            type="button"
            onClick={() => setPalette(true)}
            className="flex min-h-10 items-center gap-2 px-3 text-fg-2 transition-colors hover:text-accent"
          >
            <Search className="size-4.5" aria-hidden />
            <span className="max-md:sr-only">Find a dossier</span>
            <kbd className="font-sans text-fg-3 max-md:hidden">⌘K</kbd>
          </button>
          <nav aria-label="Main" className="flex items-center gap-1 sm:gap-2">
            <HeaderLink to="/" icon={<Plus className="size-4.5" aria-hidden />}>
              New investigation
            </HeaderLink>
            <HeaderLink to="/settings" icon={<Settings className="size-4.5" aria-hidden />}>
              Settings
            </HeaderLink>
          </nav>
        </div>
      </header>

      <main id="main" tabIndex={-1} className="mx-auto w-full max-w-7xl px-4 pb-20 pt-8 outline-none sm:px-8 sm:pt-10">
        {children}
      </main>
      <CommandPalette open={palette} onClose={() => setPalette(false)} />
    </>
  );
}

function HeaderLink({ to, icon, children }: { to: string; icon: ReactNode; children: ReactNode }) {
  return (
    <NavLink
      to={to}
      end
      className={({ isActive }) =>
        `flex min-h-10 items-center gap-2 px-3 transition-colors ${
          isActive ? "font-semibold text-fg shadow-[inset_0_-3px_var(--color-amber)]" : "text-fg-2 hover:text-accent"
        }`
      }
    >
      {icon}
      <span className="max-md:sr-only">{children}</span>
    </NavLink>
  );
}
