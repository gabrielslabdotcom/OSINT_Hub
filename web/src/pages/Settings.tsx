import { useCallback, useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from "react";
import { useLocation } from "react-router-dom";
import { ChevronDown, ExternalLink } from "lucide-react";
import { api } from "../api";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { Card, Section } from "../components/ui/Card";
import { Notice } from "../components/ui/EmptyState";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import { useHub } from "../hooks/useHub";
import { errorText, plural } from "../lib/format";
import { setThemeChoice, themeChoice } from "../lib/theme";
import type { AIService } from "../types";

const ABOUT: Record<string, string> = {
  claude: "Anthropic's models",
  openai: "GPT models",
  gemini: "Google's models",
  openrouter: "One key for models from many companies",
  mistral: "Mistral's models",
  groq: "Open models, served fast",
  xai: "Grok models",
  deepseek: "DeepSeek's models",
  local: "Runs on your own machine, or on Ollama Cloud",
  custom: "Anything that speaks the OpenAI format, such as LM Studio or vLLM",
};

export function SettingsPage() {
  return (
    <div className="max-w-4xl space-y-14">
      <h1 className="type-title">Settings</h1>
      <AIServices />
      <Sources />
      <Appearance />
    </div>
  );
}

function AIServices() {
  const { refreshStatus } = useHub();
  const [services, setServices] = useState<AIService[] | null>(null);
  const [editable, setEditable] = useState(true);
  const [hasPassword, setHasPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(useLocation().hash.slice(1) || null);

  const load = useCallback(async () => {
    try {
      const data = await api.aiSettings();
      setServices(data.services);
      setEditable(data.editable);
      setHasPassword(data.has_password);
      setError(null);
    } catch (err) {
      setError(errorText(err, "Could not load AI settings"));
    }
  }, []);

  useEffect(() => void load(), [load]);

  function onSaved(next: AIService) {
    setServices((current) => current?.map((row) => (row.id === next.id ? next : row)) ?? null);
    void refreshStatus();
  }

  return (
    <Section
      title="AI services"
      description="Add a key for any service you want to analyze dossiers with. Keys are saved in the .env file on the machine running OSINT Hub and are never shown again."
    >
      {error && <Notice tone="critical">{error}</Notice>}
      {!editable && <Locked hasPassword={hasPassword} onChange={load} />}
      {!services && !error && <div role="status" aria-label="Loading AI services" className="h-96 animate-pulse bg-raised/60" />}
      {services && (
        <Card>
          <ul className="divide-y divide-line">
            {services.map((service) => (
              <ServiceRow
                key={service.id}
                service={service}
                editable={editable}
                open={open === service.id}
                onToggle={() => setOpen(open === service.id ? null : service.id)}
                onSaved={onSaved}
                onFailed={load}
              />
            ))}
          </ul>
        </Card>
      )}
    </Section>
  );
}

function Locked({ hasPassword, onChange }: { hasPassword: boolean; onChange: () => Promise<void> }) {
  const id = useId();
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const encrypted = window.isSecureContext;

  async function unlock(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (hasPassword) await api.unlockAISettings(password);
      setPassword("");
      await onChange();
    } catch (err) {
      setError(errorText(err, "Could not unlock. Try again."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={(event) => void unlock(event)} className="mb-6 space-y-3 border-l-[3px] border-amber bg-surface px-4 py-4">
      {hasPassword ? (
        <>
          <label htmlFor={id} className="block font-semibold">
            Enter the settings password to change keys
          </label>
          <div className="flex gap-2">
            <input
              id={id}
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              autoComplete="current-password"
              className="field min-h-11 max-w-sm"
            />
            <Button type="submit" variant="primary" busy={busy} disabled={busy || !password}>
              Unlock
            </Button>
          </div>
          {!encrypted && (
            <p className="max-w-prose text-warning">
              This page is not encrypted. Someone watching your network could read the password and any key you save.
            </p>
          )}
        </>
      ) : (
        <>
          <p className="font-semibold">Set a settings password to change keys from this device</p>
          <p className="max-w-prose text-fg-2">
            On the machine running OSINT Hub, open its folder in a terminal and run this command. Then check again.
          </p>
          <code className="block overflow-x-auto font-mono">.venv/bin/osint-hub settings-password</code>
          <Button type="submit" variant="secondary" busy={busy} disabled={busy}>
            Check again
          </Button>
        </>
      )}
      {error && <p role="alert" className="text-critical">{error}</p>}
    </form>
  );
}

function stateOf(service: AIService): { tone: "ok" | "warning" | "neutral"; text: string } {
  if (service.ready) return { tone: "ok", text: "Ready" };
  if (service.key_required && !service.has_key) return { tone: "neutral", text: "No key" };
  if (service.base_url === "") return { tone: "neutral", text: "Not set up" };
  if (!service.model) return { tone: "warning", text: "Choose a model" };
  if (service.id === "local") return { tone: "neutral", text: "Not reachable" };
  return { tone: "warning", text: "Install the web extra" };
}

function ServiceRow({
  service,
  editable,
  open,
  onToggle,
  onSaved,
  onFailed,
}: {
  service: AIService;
  editable: boolean;
  open: boolean;
  onToggle: () => void;
  onSaved: (next: AIService) => void;
  onFailed: () => Promise<void>;
}) {
  const panel = useId();
  const state = stateOf(service);
  return (
    <li>
      <button
        type="button"
        aria-expanded={open}
        aria-controls={panel}
        onClick={onToggle}
        className="group grid w-full grid-cols-[minmax(0,1fr)_auto_1.25rem] items-center gap-x-4 py-3.5 text-left -outline-offset-2"
      >
        <span className="min-w-0">
          <span className="block font-semibold group-hover:text-accent">{service.label}</span>
          <span className="block text-fg-3">{ABOUT[service.id]}</span>
        </span>
        <span className="text-right">
          <Badge tone={state.tone}>{state.text}</Badge>
          {service.ready && <span className="block max-w-56 truncate text-fg-3 max-sm:hidden">{service.model}</span>}
        </span>
        <ChevronDown className={`size-5 text-fg-3 transition-transform ${open ? "rotate-180" : ""}`} aria-hidden />
      </button>
      <div id={panel} hidden={!open}>
        {open && <ServiceForm service={service} editable={editable} onSaved={onSaved} onFailed={onFailed} />}
      </div>
    </li>
  );
}

function ServiceForm({
  service,
  editable,
  onSaved,
  onFailed,
}: {
  service: AIService;
  editable: boolean;
  onSaved: (next: AIService) => void;
  /** Reloads the settings, which shows the unlock form if the pass ran out. */
  onFailed: () => Promise<void>;
}) {
  const id = useId();
  const [key, setKey] = useState("");
  const [model, setModel] = useState(service.model);
  const [url, setUrl] = useState(service.base_url ?? "");
  const [models, setModels] = useState<string[]>([]);
  const [busy, setBusy] = useState<"save" | "remove" | null>(null);
  const [result, setResult] = useState<{ tone: "neutral" | "warning" | "critical"; text: string } | null>(null);

  const changed = key.trim() !== "" || model.trim() !== service.model || url.trim() !== (service.base_url ?? "");

  async function save(event: FormEvent) {
    event.preventDefault();
    if (service.key_required && !service.has_key && !key.trim()) {
      setResult({ tone: "critical", text: "Paste a key first." });
      document.getElementById(`${id}-key`)?.focus();
      return;
    }
    if (service.id === "custom" && !url.trim()) {
      setResult({ tone: "critical", text: "Enter the address of the service first." });
      document.getElementById(`${id}-url`)?.focus();
      return;
    }
    setBusy("save");
    setResult(null);
    try {
      if (changed) {
        const next = await api.saveAIService(service.id, {
          api_key: key.trim() || undefined,
          model: model.trim(),
          base_url: service.base_url === null ? undefined : url.trim(),
        });
        setKey("");
        setModel(next.model);
        setUrl(next.base_url ?? "");
        onSaved(next);
      }
      const saved = changed ? "Saved, but " : "";
      const check = await api.checkAIService(service.id);
      setModels(check.models);
      const known = check.models.length === 0 || check.models.some((name) => name === model.trim() || name === `${model.trim()}:latest`);
      if (!check.ok) setResult({ tone: "critical", text: `${saved}${check.message}` });
      else if (!model.trim()) {
        setResult({ tone: "warning", text: `Connected. Now choose one of ${plural(check.models.length, "model")} and save.` });
        document.getElementById(`${id}-model`)?.focus();
      } else if (!known) {
        setResult({ tone: "warning", text: `Connected, but ${service.label} does not list a model called “${model.trim()}”.` });
      } else setResult({ tone: "neutral", text: `Connected. ${service.label} is ready to use.` });
    } catch (err) {
      setResult({ tone: "critical", text: errorText(err, "Could not save. Try again.") });
      void onFailed();
    } finally {
      setBusy(null);
    }
  }

  async function removeKey() {
    setBusy("remove");
    setResult(null);
    try {
      onSaved(await api.saveAIService(service.id, { api_key: "" }));
      setModels([]);
      setResult({ tone: "neutral", text: "Key removed from .env." });
    } catch (err) {
      setResult({ tone: "critical", text: errorText(err, "Could not remove the key. Try again.") });
      void onFailed();
    } finally {
      setBusy(null);
    }
  }

  return (
    <form onSubmit={(event) => void save(event)} noValidate className="space-y-5 border-l-[3px] border-amber py-2 pb-6 pl-5">
      <fieldset disabled={!editable || busy !== null} className="space-y-5">
        <Row
          id={`${id}-key`}
          label={service.key_required ? "API key" : "API key (optional)"}
          aside={
            service.keys_url && (
              <a href={service.keys_url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-accent hover:underline">
                Get a key
                <ExternalLink className="size-3.5" aria-hidden />
              </a>
            )
          }
        >
          <input
            id={`${id}-key`}
            type="password"
            value={key}
            onChange={(event) => setKey(event.target.value)}
            placeholder={service.has_key ? "Saved. Paste a new key to replace it." : "Paste your key"}
            autoComplete="off"
            data-1p-ignore
            data-lpignore="true"
            spellCheck={false}
            className="field min-h-11"
          />
        </Row>
        {service.base_url !== null && (
          <Row id={`${id}-url`} label="Address">
            <input
              id={`${id}-url`}
              type="url"
              value={url}
              onChange={(event) => setUrl(event.target.value)}
              placeholder="http://127.0.0.1:1234/v1"
              autoComplete="off"
              spellCheck={false}
              className="field min-h-11 font-mono"
            />
          </Row>
        )}
        <Row id={`${id}-model`} label="Model" aside={models.length > 0 && <span className="text-fg-3">{models.length} available</span>}>
          <input
            id={`${id}-model`}
            value={model}
            onChange={(event) => setModel(event.target.value)}
            list={`${id}-models`}
            placeholder={models.length ? "Type to search the list" : "Save your key to see the list"}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            className="field min-h-11 font-mono"
          />
          <datalist id={`${id}-models`}>
            {models.map((name) => (
              <option key={name} value={name} />
            ))}
          </datalist>
        </Row>
      </fieldset>
      {result && <Notice tone={result.tone}>{result.text}</Notice>}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" variant="primary" busy={busy === "save"} disabled={!editable || busy !== null}>
          {changed || (service.key_required && !service.has_key) ? "Save and test" : "Test connection"}
        </Button>
        {service.has_key && (
          <Button variant="ghost" busy={busy === "remove"} disabled={!editable || busy !== null} onClick={() => void removeKey()}>
            Remove key
          </Button>
        )}
      </div>
    </form>
  );
}

function Row({ id, label, aside, children }: { id: string; label: string; aside?: ReactNode; children: ReactNode }) {
  return (
    <div>
      <div className="mb-1.5 flex items-baseline justify-between gap-3">
        <label htmlFor={id} className="font-semibold">
          {label}
        </label>
        {aside}
      </div>
      {children}
    </div>
  );
}

function Sources() {
  const { status, statusError } = useHub();
  const rows = Object.entries(status?.collectors ?? {});
  const ready = rows.filter(([, row]) => row.configured).length;
  const { hash } = useLocation();
  const top = useRef<HTMLDivElement>(null);

  // The list above it changes height as it loads, so wait for the data before scrolling.
  useEffect(() => {
    if (hash === "#sources" && status) top.current?.scrollIntoView();
  }, [hash, status]);

  return (
    <div ref={top} className="scroll-mt-24">
    <Section
      title="Sources"
      description={
        status
          ? `${ready} of ${rows.length} are ready. The others are skipped until you add their keys to .env.`
          : statusError
            ? "Could not load the source list."
            : "Checking sources…"
      }
    >
      <Card>
        <ul className="gap-x-10 sm:columns-2">
          {rows.map(([name, row]) => (
            <li key={name} className="flex break-inside-avoid justify-between gap-4 border-b border-line py-2">
              {row.label}
              <Badge tone={row.configured ? "ok" : "neutral"}>
                {row.configured ? "Ready" : name === "user_scanner" ? "Not installed" : "No key"}
              </Badge>
            </li>
          ))}
        </ul>
      </Card>
    </Section>
    </div>
  );
}

function Appearance() {
  const [choice, setChoice] = useState(themeChoice);
  return (
    <SegmentedControl
      legend="Appearance"
      value={choice}
      onChange={(next) => {
        setChoice(next);
        setThemeChoice(next);
      }}
      options={[
        { value: "system", label: "Match my computer" },
        { value: "light", label: "Light" },
        { value: "dark", label: "Dark" },
      ]}
    />
  );
}
