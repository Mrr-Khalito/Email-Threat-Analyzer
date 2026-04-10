import React, { useId } from "react";
import { cx } from "./ui";

type Props = {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label?: string;
  description?: string;
  disabled?: boolean;
  aria?: string;
};

const Toggle: React.FC<Props> = ({
  checked,
  onChange,
  label,
  description,
  disabled = false,
  aria,
}) => {
  const id = useId();
  const contentId = `${id}-description`;

  const switchControl = (
    <button
      type="button"
      id={label ? id : undefined}
      role="switch"
      aria-checked={checked}
      aria-describedby={aria ?? (description ? contentId : undefined)}
      aria-label={label ?? "Toggle"}
      onClick={() => {
        if (!disabled) onChange(!checked);
      }}
      disabled={disabled}
      className={cx(
        "relative inline-flex h-7 w-12 shrink-0 items-center rounded-full border transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 focus-visible:ring-offset-2 focus-visible:ring-offset-slate-950",
        checked
          ? "border-cyan-500/40 bg-cyan-500"
          : "border-slate-700 bg-slate-700 hover:bg-slate-600",
      )}
    >
      <span
        aria-hidden="true"
        className={cx(
          "inline-block h-5 w-5 transform rounded-full bg-white shadow transition-transform",
          checked ? "translate-x-5" : "translate-x-1",
        )}
      />
    </button>
  );

  if (!label) return switchControl;

  return (
    <div className="flex items-start justify-between gap-4 rounded-2xl border border-slate-800 bg-slate-900/70 p-4 transition hover:border-slate-700">
      <div className="space-y-1">
        <label
          htmlFor={id}
          className="cursor-pointer text-sm font-semibold text-slate-50"
        >
          {label}
        </label>
        {description ? (
          <p id={contentId} className="text-sm leading-6 text-slate-400">
            {description}
          </p>
        ) : null}
      </div>
      {switchControl}
    </div>
  );
};

export default Toggle;
