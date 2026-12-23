import { useFormatDate } from "@/lib/use-format-date";

export function DateTime({ value, fallback }: { value: string | null; fallback?: string }) {
  const format = useFormatDate();
  if (!value) return <span className="text-muted-foreground">{fallback}</span>;
  return (
    <time dateTime={value} title={value} className="whitespace-nowrap">
      {format(value)}
    </time>
  );
}
