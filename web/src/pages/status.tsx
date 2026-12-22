import { useQuery } from "@tanstack/react-query";
import { CheckCircle2, RefreshCw, XCircle } from "lucide-react";
import { useTranslation } from "react-i18next";
import { ErrorDetails } from "@/components/error-details";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { fetchHealth, fetchVersion, systemKeys } from "@/lib/system";

const KNOWN_FIELDS = ["status", "version", "commit", "build_date", "attribution"] as const;
type KnownField = (typeof KNOWN_FIELDS)[number];

function isKnownField(key: string): key is KnownField {
  return (KNOWN_FIELDS as readonly string[]).includes(key);
}

function FieldList({ data }: { data: Record<string, unknown> }) {
  const { t } = useTranslation();
  const entries = Object.entries(data).filter(
    ([, v]) => typeof v === "string" || typeof v === "number" || typeof v === "boolean",
  );
  if (entries.length === 0) return null;
  return (
    <dl className="grid grid-cols-1 gap-x-4 gap-y-2 text-sm sm:grid-cols-[minmax(8rem,auto)_1fr]">
      {entries.map(([key, value]) => (
        <div key={key} className="contents">
          <dt className="text-muted-foreground">
            {isKnownField(key) ? t(`status.fields.${key}`) : key}
          </dt>
          <dd className="font-mono break-all">{String(value)}</dd>
        </div>
      ))}
    </dl>
  );
}

/** Live health + version cards; shared by /status and the admin "System Health" page. */
export function SystemStatusPanel() {
  const { t } = useTranslation();
  const health = useQuery({
    queryKey: systemKeys.health,
    queryFn: ({ signal }) => fetchHealth(signal),
    retry: false,
  });
  const version = useQuery({
    queryKey: systemKeys.version,
    queryFn: ({ signal }) => fetchVersion(signal),
    retry: false,
  });
  const refreshing = health.isFetching || version.isFetching;

  return (
    <div className="flex flex-col gap-4" aria-busy={refreshing}>
      <div>
        <Button
          variant="outline"
          size="sm"
          disabled={refreshing}
          onClick={() => {
            void health.refetch();
            void version.refetch();
          }}
        >
          <RefreshCw aria-hidden="true" className={refreshing ? "animate-spin" : undefined} />
          {t("status.refresh")}
        </Button>
      </div>
      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>{t("status.health")}</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            {health.isPending ? (
              <p role="status">{t("common.loading")}</p>
            ) : health.isError ? (
              <>
                <p className="flex items-center gap-2 font-medium text-destructive">
                  <XCircle aria-hidden="true" className="size-5" />
                  {t("status.unavailable")}
                </p>
                <ErrorDetails error={health.error} />
              </>
            ) : (
              <>
                <p className="flex items-center gap-2 font-medium text-success" role="status">
                  <CheckCircle2 aria-hidden="true" className="size-5" />
                  {t("status.operational")}
                </p>
                <FieldList data={health.data} />
              </>
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>{t("status.version")}</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            {version.isPending ? (
              <p role="status">{t("common.loading")}</p>
            ) : version.isError ? (
              <ErrorDetails error={version.error} />
            ) : (
              <FieldList data={version.data} />
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

export function StatusPage() {
  const { t } = useTranslation();
  return (
    <div className="flex w-full max-w-3xl flex-col gap-4">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{t("status.title")}</h1>
        <CardDescription>{t("status.description")}</CardDescription>
      </div>
      <SystemStatusPanel />
    </div>
  );
}
