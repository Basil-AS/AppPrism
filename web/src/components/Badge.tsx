import type { ReactNode } from "react";

export type BadgeTone = "neutral" | "ok" | "warn" | "err" | "info" | "accent";

export function Badge({
  tone = "neutral",
  children,
  title,
}: {
  tone?: BadgeTone;
  children: ReactNode;
  title?: string;
}) {
  const cls = tone === "neutral" ? "badge" : `badge badge-${tone}`;
  return (
    <span className={cls} title={title}>
      {children}
    </span>
  );
}

export function SignatureBadge({ state }: { state: string | null | undefined }) {
  if (state === "valid") return <Badge tone="ok">Valid signature</Badge>;
  if (state === "invalid") return <Badge tone="err">Invalid signature</Badge>;
  if (state === "unsigned") return <Badge tone="warn">Unsigned</Badge>;
  return <Badge tone="neutral">Unverified</Badge>;
}

export function TierBadge({ tier }: { tier: "E0" | "E1" }) {
  return (
    <Badge
      tone={tier === "E1" ? "accent" : "warn"}
      title={
        tier === "E1"
          ? "Static code/symbol reference inside DEX or ELF"
          : "Static manifest flag, string literal, or domain indicator"
      }
    >
      {tier}
    </Badge>
  );
}

export function JobStatusBadge({ status }: { status: string }) {
  if (status === "completed") return <Badge tone="ok">Completed</Badge>;
  if (status === "partial") return <Badge tone="warn">Partial</Badge>;
  if (status === "running") return <Badge tone="info">Running</Badge>;
  if (status === "queued") return <Badge tone="info">Queued</Badge>;
  if (status === "cancelled") return <Badge tone="neutral">Cancelled</Badge>;
  if (status === "unavailable") return <Badge tone="warn">Unavailable</Badge>;
  return <Badge tone="err">Failed</Badge>;
}

export function IsolationBadge({
  backend,
  level,
}: {
  backend?: string | null;
  level?: string | null;
}) {
  if (level === "container") {
    return (
      <Badge tone="ok" title={`Isolated container (${backend ?? "docker"})`}>
        Container
      </Badge>
    );
  }
  if (level === "namespace_sandbox") {
    return <Badge tone="info">Namespace sandbox</Badge>;
  }
  if (level === "observations_only") {
    return <Badge tone="accent">KB re-evaluation</Badge>;
  }
  if (level === "process_sandbox") {
    return (
      <Badge
        tone="warn"
        title="Local subprocess sandbox (no network blocking; use Docker/Podman for container isolation)"
      >
        Process sandbox
      </Badge>
    );
  }
  return <Badge tone="neutral">{level ?? "unknown"}</Badge>;
}
