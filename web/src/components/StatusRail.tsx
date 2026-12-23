import { useState } from "react";
import { Check, Minus } from "lucide-react";
import { useHub } from "../hooks/useHub";
import { Button } from "./ui/Button";
import { Modal } from "./ui/Modal";

/** Compact source count that opens the full readiness list. */
export function StatusRail() {
  const { status, statusError } = useHub();
  const [open, setOpen] = useState(false);

  if (!status) {
    return <p className="px-2.5 py-2 text-fg-3">{statusError ? "Source status unavailable" : "Checking sources…"}</p>;
  }

  const sources = Object.entries(status.collectors);
  const ready = sources.filter(([, row]) => row.configured).length;
  const { local, claude } = status.llm;

  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        className="w-full rounded-md px-2.5 py-2 text-left text-fg-3 transition-colors hover:bg-hover hover:text-fg"
      >
        {ready} of {sources.length} sources ready
      </button>
      <Modal open={open} onClose={() => setOpen(false)} label="Source readiness" className="max-w-lg">
        <div className="max-h-[80dvh] overflow-y-auto p-5">
          <h2 className="text-base font-semibold">Source readiness</h2>
          <p className="mt-1 text-fg-3">{status.env_hint} Sources that are not ready are skipped.</p>

          <h3 className="mt-5 font-medium">Analysis models</h3>
          <ul className="mt-1 divide-y divide-line">
            <Row
              label={local?.label ?? "Ollama"}
              ready={Boolean(local?.reachable)}
              detail={local?.reachable ? (local.model ?? "Ready") : "Not reachable. Check OLLAMA_BASE_URL."}
            />
            <Row
              label={claude?.label ?? "Claude"}
              ready={Boolean(claude?.reachable)}
              detail={
                claude?.reachable
                  ? (claude.model ?? "Ready")
                  : claude?.configured
                    ? "Install the web extra"
                    : "Needs ANTHROPIC_API_KEY"
              }
            />
          </ul>

          <h3 className="mt-5 font-medium">Collectors</h3>
          <ul className="mt-1 divide-y divide-line">
            {sources.map(([name, row]) => (
              <Row
                key={name}
                label={row.label}
                ready={row.configured}
                detail={
                  row.configured ? "Ready" : name === "user_scanner" ? "Install the people extra" : "Needs a key in .env"
                }
              />
            ))}
          </ul>
          <div className="mt-5 flex justify-end">
            <Button onClick={() => setOpen(false)}>Close</Button>
          </div>
        </div>
      </Modal>
    </>
  );
}

function Row({ label, ready, detail }: { label: string; ready: boolean; detail: string }) {
  const Icon = ready ? Check : Minus;
  return (
    <li className="flex items-center gap-2.5 py-2">
      <Icon className={`size-4 shrink-0 ${ready ? "text-ok" : "text-fg-3"}`} aria-hidden />
      <span>{label}</span>
      <span className="ml-auto text-right text-fg-3">{detail}</span>
    </li>
  );
}
