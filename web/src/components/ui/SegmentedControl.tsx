import { useId } from "react";

export type SegmentOption<T extends string> = { value: T; label: string; disabled?: boolean };

/** Single choice from a short list, built on radio inputs for keyboard support. */
export function SegmentedControl<T extends string>({
  legend,
  hideLegend = false,
  value,
  options,
  onChange,
}: {
  legend: string;
  hideLegend?: boolean;
  value: T;
  options: SegmentOption<T>[];
  onChange: (value: T) => void;
}) {
  const name = useId();
  return (
    <fieldset>
      <legend className={hideLegend ? "sr-only" : "type-heading mb-2"}>{legend}</legend>
      <div className="flex max-w-full flex-wrap gap-2">
        {options.map((option) => (
          <label
            key={option.value}
            className={`relative flex min-h-10 items-center gap-2 border px-3.5 transition-colors has-focus-visible:outline-2 has-focus-visible:outline-accent ${
              option.value === value
                ? "border-fg bg-fg font-semibold text-canvas"
                : option.disabled
                  ? "cursor-not-allowed border-line text-fg-3"
                  : "cursor-pointer border-line-strong text-fg-2 hover:border-fg hover:text-fg"
            }`}
          >
            <input
              type="radio"
              name={name}
              value={option.value}
              checked={option.value === value}
              disabled={option.disabled}
              onChange={() => onChange(option.value)}
              className="absolute inset-0 appearance-none opacity-0"
            />
            {option.label}
          </label>
        ))}
      </div>
    </fieldset>
  );
}
