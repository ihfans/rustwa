import { useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { useTranslation } from "react-i18next";
import { ErrorDetails } from "@/components/error-details";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { authKeys, useCan, useMe } from "@/lib/session";
import {
  fetchSecuritySettings,
  type SecuritySettings,
  tenantKeys,
  updateSecuritySettings,
} from "@/lib/tenant-api";
import { useAction } from "@/lib/use-action";

/** Security policy of the active workspace, for those who may change it. */
export function WorkspaceSecurityCard() {
  const { t } = useTranslation();
  const me = useMe();
  const can = useCan();
  const tenant = me?.tenant;
  const blocked = Boolean(tenant?.require_2fa && !me?.session.mfa_method);
  const enabled = can("security.manage") && tenant?.status === "active" && !blocked;
  const query = useQuery({
    queryKey: tenantKeys.security(tenant?.id ?? ""),
    queryFn: ({ signal }) => fetchSecuritySettings(signal),
    enabled,
    // The form keeps what is being typed.
    refetchOnWindowFocus: false,
  });
  if (!enabled || !tenant) return null;
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("security.title", { name: tenant.name })}</CardTitle>
        <CardDescription>{t("security.description")}</CardDescription>
      </CardHeader>
      <CardContent>
        {query.error ? <ErrorDetails error={query.error} title={t("errors.loadFailed")} /> : null}
        {query.isPending ? <p role="status">{t("common.loading")}</p> : null}
        {query.data ? (
          <SecurityForm key={tenant.id} tenantId={tenant.id} settings={query.data} />
        ) : null}
      </CardContent>
    </Card>
  );
}

/** Empty = no limit; undefined = not a whole number in range. */
export function parseLimit(text: string, min: number, max: number): number | null | undefined {
  const trimmed = text.trim();
  if (trimmed === "") return null;
  if (!/^\d+$/.test(trimmed)) return undefined;
  const value = Number(trimmed);
  return value >= min && value <= max ? value : undefined;
}

function SecurityForm({ tenantId, settings }: { tenantId: string; settings: SecuritySettings }) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const action = useAction(updateSecuritySettings);
  const [require2fa, setRequire2fa] = useState(settings.require_2fa);
  const [idle, setIdle] = useState(settings.idle_timeout_minutes?.toString() ?? "");
  const [maxAge, setMaxAge] = useState(settings.max_session_hours?.toString() ?? "");
  const [networks, setNetworks] = useState(settings.ip_allowlist.join("\n"));
  const [submitted, setSubmitted] = useState(false);
  const [saved, setSaved] = useState(false);
  const idleValue = parseLimit(idle, 5, 10080);
  const maxAgeValue = parseLimit(maxAge, 1, 720);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setSubmitted(true);
    setSaved(false);
    if (idleValue === undefined || maxAgeValue === undefined) return;
    const result = await action.run({
      require_2fa: require2fa,
      idle_timeout_minutes: idleValue,
      max_session_hours: maxAgeValue,
      ip_allowlist: networks.split(/[\s,]+/).filter(Boolean),
    });
    if (!result.ok) return;
    queryClient.setQueryData(tenantKeys.security(tenantId), result.data);
    setNetworks(result.data.ip_allowlist.join("\n"));
    setSaved(true);
    void queryClient.invalidateQueries({ queryKey: authKeys.me });
  };

  return (
    <form noValidate className="flex max-w-md flex-col gap-4" onSubmit={submit}>
      <label className="flex items-start gap-2 text-sm">
        <input
          type="checkbox"
          className="mt-0.5 size-4 accent-primary"
          checked={require2fa}
          onChange={(event) => setRequire2fa(event.target.checked)}
        />
        <span>
          <span className="block font-medium">{t("security.require2fa")}</span>
          <span className="text-xs text-muted-foreground">{t("security.require2faHint")}</span>
        </span>
      </label>
      <Field
        label={t("security.idle")}
        hint={t("security.idleHint")}
        error={submitted && idleValue === undefined ? t("security.idleInvalid") : undefined}
      >
        {(control) => (
          <Input
            {...control}
            inputMode="numeric"
            value={idle}
            onChange={(event) => setIdle(event.target.value)}
          />
        )}
      </Field>
      <Field
        label={t("security.maxAge")}
        hint={t("security.maxAgeHint")}
        error={submitted && maxAgeValue === undefined ? t("security.maxAgeInvalid") : undefined}
      >
        {(control) => (
          <Input
            {...control}
            inputMode="numeric"
            value={maxAge}
            onChange={(event) => setMaxAge(event.target.value)}
          />
        )}
      </Field>
      <Field label={t("security.networks")} hint={t("security.networksHint")}>
        {(control) => (
          <textarea
            {...control}
            rows={3}
            className="w-full rounded-md border border-input bg-card px-3 py-2 font-mono text-sm focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
            value={networks}
            onChange={(event) => setNetworks(event.target.value)}
          />
        )}
      </Field>
      <Button type="submit" className="self-start" aria-disabled={action.pending || undefined}>
        {action.pending ? t("common.working") : t("common.save")}
      </Button>
      {saved ? <Alert tone="success">{t("security.saved")}</Alert> : null}
      {action.error ? <ErrorDetails error={action.error} title={t("errors.actionFailed")} /> : null}
    </form>
  );
}
