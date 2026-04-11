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
        "toggle-switch",
        checked && "is-on",
      )}
    >
      <span aria-hidden="true" className="toggle-knob" />
    </button>
  );

  if (!label) return switchControl;

  return (
    <div className="toggle-row">
      <div className="toggle-copy">
        <label
          htmlFor={id}
          className="toggle-label"
        >
          {label}
        </label>
        {description ? (
          <p id={contentId} className="toggle-description">
            {description}
          </p>
        ) : null}
      </div>
      {switchControl}
    </div>
  );
};

export default Toggle;
