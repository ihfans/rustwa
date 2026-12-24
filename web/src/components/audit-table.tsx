import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { DateTime } from "@/components/date-time";
import { Table, Td, Th } from "@/components/ui/table";
import type { AuditEntry } from "@/lib/tenant-api";

function hasMetadata(metadata: unknown): boolean {
  return typeof metadata === "object" && metadata !== null && Object.keys(metadata).length > 0;
}

/** Audit entries; `scope` adds a column that says whose log an entry belongs to. */
export function AuditTable<T extends AuditEntry>({
  entries,
  scope,
  reason,
}: {
  entries: T[];
  scope?: { label: string; render: (entry: T) => ReactNode };
  /** Adds a column with the written justification. */
  reason?: (entry: T) => string | null;
}) {
  const { t } = useTranslation();
  return (
    <Table label={t("nav.audit")}>
      <thead>
        <tr>
          <Th>{t("audit.time")}</Th>
          {scope ? <Th>{scope.label}</Th> : null}
          <Th>{t("audit.action")}</Th>
          <Th>{t("audit.actor")}</Th>
          <Th>{t("audit.resource")}</Th>
          {reason ? <Th>{t("audit.reason")}</Th> : null}
          <Th>{t("common.ip")}</Th>
          <Th>{t("audit.details")}</Th>
        </tr>
      </thead>
      <tbody>
        {entries.map((entry) => (
          <tr key={entry.id}>
            <Td>
              <DateTime value={entry.created_at} />
            </Td>
            {scope ? <Td className="text-xs">{scope.render(entry)}</Td> : null}
            <Td className="font-mono text-xs">{entry.action}</Td>
            <Td className="text-xs">
              {entry.actor_type}
              {entry.actor_id ? (
                <span className="block font-mono text-muted-foreground">{entry.actor_id}</span>
              ) : null}
            </Td>
            <Td className="text-xs">
              {entry.resource_type ?? "-"}
              {entry.resource_id ? (
                <span className="block font-mono text-muted-foreground">{entry.resource_id}</span>
              ) : null}
            </Td>
            {reason ? (
              <Td className="min-w-48 max-w-xs text-xs break-words">
                {/* Typed by a person: kept as text, and isolated so it cannot reorder the row. */}
                <bdi>{reason(entry) || "-"}</bdi>
              </Td>
            ) : null}
            <Td className="font-mono text-xs">{entry.ip ?? "-"}</Td>
            <Td>
              {hasMetadata(entry.metadata) ? (
                <details>
                  <summary className="cursor-pointer text-xs">{t("audit.show")}</summary>
                  <pre className="mt-2 max-w-sm overflow-x-auto text-xs">
                    {JSON.stringify(entry.metadata, null, 2)}
                  </pre>
                </details>
              ) : (
                "-"
              )}
            </Td>
          </tr>
        ))}
      </tbody>
    </Table>
  );
}
