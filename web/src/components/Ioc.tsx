import { useEffect, useState } from "react";
import { Check, Copy } from "lucide-react";

/** An indicator (host, IP, URL, CVE) that copies on click. */
export function Ioc({ value, className = "" }: { value: string; className?: string }) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(false), 1200);
    return () => window.clearTimeout(timer);
  }, [copied]);

  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
    } catch {
      /* clipboard may be denied */
    }
  }

  const Icon = copied ? Check : Copy;
  return (
    <button
      type="button"
      onClick={() => void copy()}
      title="Copy"
      className={`group relative inline max-w-full rounded-sm text-left font-mono text-[0.8125rem] break-all hover:text-accent ${className}`}
    >
      {value}
      <Icon
        className={`ml-1.5 inline size-3 align-[-1px] ${copied ? "text-ok" : "opacity-0 group-hover:opacity-100 group-focus-visible:opacity-100"}`}
        aria-hidden
      />
      <span className="sr-only" aria-live="polite">
        {copied ? "Copied" : ""}
      </span>
    </button>
  );
}
