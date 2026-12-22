import type * as React from "react";
import { cn } from "@/lib/utils";

type Tone = "info" | "success" | "error";

const tones: Record<Tone, string> = {
  info: "border-border bg-muted text-foreground",
  success: "border-success/40 bg-success/10 text-foreground",
  error: "border-destructive/50 bg-destructive/10 text-foreground",
};

export function Alert({
  tone = "info",
  className,
  ...props
}: React.ComponentProps<"div"> & { tone?: Tone }) {
  return (
    <div
      role={tone === "error" ? "alert" : "status"}
      className={cn("rounded-md border px-4 py-3 text-sm", tones[tone], className)}
      {...props}
    />
  );
}
