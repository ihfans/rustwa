import type * as React from "react";
import { cn } from "@/lib/utils";

const tones = {
  neutral: "border-border bg-muted text-foreground",
  success: "border-success/40 bg-success/10 text-foreground",
  danger: "border-destructive/50 bg-destructive/10 text-foreground",
};

export function Badge({
  tone = "neutral",
  className,
  ...props
}: React.ComponentProps<"span"> & { tone?: keyof typeof tones }) {
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-medium whitespace-nowrap",
        tones[tone],
        className,
      )}
      {...props}
    />
  );
}
