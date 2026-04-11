import React from "react";

export function cx(...parts: Array<string | false | null | undefined>) {
  return parts.filter(Boolean).join(" ");
}

type ButtonVariant = "primary" | "secondary" | "ghost" | "destructive";
type ButtonSize = "sm" | "md";

const buttonStyles: Record<ButtonVariant, string> = {
  primary: "ui-btn--primary",
  secondary: "ui-btn--secondary",
  ghost: "ui-btn--ghost",
  destructive: "ui-btn--destructive",
};

const buttonSizes: Record<ButtonSize, string> = {
  sm: "ui-btn--sm",
  md: "ui-btn--md",
};

export type ButtonProps = React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: ButtonVariant;
  size?: ButtonSize;
};

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  (
    {
      className,
      variant = "secondary",
      size = "md",
      type = "button",
      ...props
    },
    ref,
  ) => (
    <button
      ref={ref}
      type={type}
      className={cx(
        "ui-btn",
        buttonStyles[variant],
        buttonSizes[size],
        className,
      )}
      {...props}
    />
  ),
);
Button.displayName = "Button";

export function Card({
  className,
  ...props
}: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cx("ui-card", className)} {...props} />;
}

export function CardHeader({
  className,
  ...props
}: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cx("ui-card-header", className)} {...props} />;
}

export function CardBody({
  className,
  ...props
}: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cx("ui-card-body", className)} {...props} />;
}

export function SectionHeader({
  title,
  description,
  action,
  className,
}: {
  title: string;
  description?: string;
  action?: React.ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cx(
        "section-header",
        className,
      )}
    >
      <div className="section-header-copy">
        <h2 className="section-header-title">
          {title}
        </h2>
        {description ? (
          <p className="section-header-description">
            {description}
          </p>
        ) : null}
      </div>
      {action ? <div className="section-header-action">{action}</div> : null}
    </div>
  );
}

export function Badge({
  children,
  className,
  tone = "neutral",
}: {
  children: React.ReactNode;
  className?: string;
  tone?:
    | "neutral"
    | "safe"
    | "low"
    | "medium"
    | "high"
    | "critical"
    | "info"
    | "warning";
}) {
  const tones: Record<string, string> = {
    neutral: "ui-badge--neutral",
    safe: "ui-badge--safe",
    low: "ui-badge--low",
    medium: "ui-badge--medium",
    warning: "ui-badge--warning",
    high: "ui-badge--high",
    critical: "ui-badge--critical",
    info: "ui-badge--info",
  };

  return (
    <span
      className={cx(
        "ui-badge",
        tones[tone],
        className,
      )}
    >
      {children}
    </span>
  );
}

export function EmptyState({
  icon,
  title,
  description,
  action,
}: {
  icon: React.ReactNode;
  title: string;
  description: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="empty-state">
      <div className="empty-state__icon">
        {icon}
      </div>
      <h3 className="empty-state__title">
        {title}
      </h3>
      <p className="empty-state__description">
        {description}
      </p>
      {action ? <div className="empty-state__action">{action}</div> : null}
    </div>
  );
}

export function LoadingState({ label = "Loading" }: { label?: string }) {
  return (
    <div className="loading-state">
      <span className="loading-state__spinner" aria-hidden="true" />
      <span className="loading-state__label">{label}</span>
    </div>
  );
}
