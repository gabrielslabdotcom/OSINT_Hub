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
      <legend className={hideLegend ? "sr-only" : "mb-1.5 font-medium"}>{legend}</legend>
      <div className="inline-flex max-w-full flex-wrap gap-1 rounded-lg border border-line bg-canvas p-1">
        {options.map((option) => (
          <label
            key={option.value}
            className={`relative rounded-md px-3 py-1.5 transition-colors has-focus-visible:outline-2 has-focus-visible:outline-accent ${
              option.value === value
                ? "bg-hover text-fg"
                : option.disabled
                  ? "cursor-not-allowed text-fg-3 opacity-60"
                  : "cursor-pointer text-fg-3 hover:text-fg"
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
