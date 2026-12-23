import { type FormEvent, useState } from "react";
import { useTranslation } from "react-i18next";
import { ErrorDetails } from "@/components/error-details";
import { Button } from "@/components/ui/button";
import { Dialog, DialogActions } from "@/components/ui/dialog";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { permissionLabel } from "@/lib/labels";
import { useMe } from "@/lib/session";
import { type ApiKeyWithSecret, createApiKey } from "@/lib/tenant-api";
import { useAction } from "@/lib/use-action";

const EXPIRY_DAYS = ["30", "90", "365"] as const;
type Expiry = (typeof EXPIRY_DAYS)[number] | "custom" | "never";

/** Identity, billing, security and approval decisions always need a signed-in person. */
const PERSON_ONLY = new Set([
  "api_key.manage",
  "user.manage",
  "billing.manage",
  "security.manage",
  "approval.decide",
]);

/** Permissions a key can hold: never more than its creator has. */
export function grantablePermissions(permissions: string[]): string[] {
  return permissions
    .filter((permission) => !permission.startsWith("platform.") && !PERSON_ONLY.has(permission))
    .sort();
}

/** Expiry as RFC 3339, or undefined for a key without expiry. */
export function expiryTimestamp(expiry: Expiry, date: string, now: Date): string | undefined {
  if (expiry === "never") return undefined;
  if (expiry === "custom") return new Date(`${date}T23:59:59`).toISOString();
  return new Date(now.getTime() + Number(expiry) * 86_400_000).toISOString();
}

export function CreateApiKeyDialog({
  onCreated,
  onClose,
}: {
  onCreated: (issued: ApiKeyWithSecret) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const available = grantablePermissions(useMe()?.permissions ?? []);
  const action = useAction(createApiKey);
  const [name, setName] = useState("");
  const [permissions, setPermissions] = useState<string[]>([]);
  const [expiry, setExpiry] = useState<Expiry>("90");
  const [date, setDate] = useState("");
  const [ips, setIps] = useState("");
  const [submitted, setSubmitted] = useState(false);

  const dateValid =
    expiry !== "custom" || (date !== "" && Date.parse(`${date}T23:59:59`) > Date.now());
  const nameError = submitted && !name.trim() ? t("apiKeys.errors.nameRequired") : undefined;
  const dateError = submitted && !dateValid ? t("apiKeys.errors.dateInvalid") : undefined;
  const permissionError = submitted && permissions.length === 0;

  const close = () => {
    if (!action.pending) onClose();
  };

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setSubmitted(true);
    if (!name.trim() || permissions.length === 0 || !dateValid) return;
    const allowedIps = ips.split(/[\s,]+/).filter(Boolean);
    const expiresAt = expiryTimestamp(expiry, date, new Date());
    const result = await action.run({
      name: name.trim(),
      permissions,
      ...(allowedIps.length > 0 ? { allowed_ips: allowedIps } : {}),
      ...(expiresAt ? { expires_at: expiresAt } : {}),
    });
    if (result.ok) onCreated(result.data);
  };

  return (
    <Dialog title={t("apiKeys.create")} onClose={close} className="max-w-lg">
      <form noValidate onSubmit={submit} className="flex flex-col gap-4">
        <Field label={t("apiKeys.name")} hint={t("apiKeys.nameHint")} error={nameError}>
          {(control) => (
            <Input
              {...control}
              data-autofocus
              autoComplete="off"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          )}
        </Field>
        <fieldset aria-describedby={permissionError ? "api-key-permission-error" : undefined}>
          <legend className="text-sm font-medium">{t("apiKeys.permissions")}</legend>
          <p className="mt-1 text-xs text-muted-foreground">{t("apiKeys.permissionsHint")}</p>
          <div className="mt-2 grid max-h-56 gap-1 overflow-y-auto rounded-md border p-2">
            {available.map((permission) => (
              <label
                key={permission}
                className="flex items-start gap-2 rounded px-1 py-1 text-sm hover:bg-muted"
              >
                <input
                  type="checkbox"
                  className="mt-0.5 size-4 accent-primary"
                  checked={permissions.includes(permission)}
                  onChange={(e) =>
                    setPermissions((current) =>
                      e.target.checked
                        ? [...current, permission]
                        : current.filter((p) => p !== permission),
                    )
                  }
                />
                <span>
                  {permissionLabel(t, permission)}{" "}
                  <code className="text-xs text-muted-foreground">{permission}</code>
                </span>
              </label>
            ))}
            {available.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t("apiKeys.noPermissions")}</p>
            ) : null}
          </div>
          {permissionError ? (
            <p id="api-key-permission-error" className="mt-2 text-sm text-destructive">
              {t("apiKeys.errors.permissionRequired")}
            </p>
          ) : null}
        </fieldset>
        <Field
          label={t("apiKeys.expires")}
          hint={expiry === "never" ? t("apiKeys.neverExpiresHint") : undefined}
        >
          {(control) => (
            <Select
              {...control}
              value={expiry}
              onChange={(e) => setExpiry(e.target.value as Expiry)}
            >
              {EXPIRY_DAYS.map((days) => (
                <option key={days} value={days}>
                  {t("apiKeys.expiryDays", { count: Number(days) })}
                </option>
              ))}
              <option value="custom">{t("apiKeys.expiryCustom")}</option>
              <option value="never">{t("apiKeys.expiryNever")}</option>
            </Select>
          )}
        </Field>
        {expiry === "custom" ? (
          <Field label={t("apiKeys.expiryDate")} error={dateError}>
            {(control) => (
              <Input
                {...control}
                type="date"
                value={date}
                onChange={(e) => setDate(e.target.value)}
              />
            )}
          </Field>
        ) : null}
        <Field label={t("apiKeys.allowedIpsOptional")} hint={t("apiKeys.allowedIpsHint")}>
          {(control) => (
            <Input
              {...control}
              autoComplete="off"
              spellCheck={false}
              className="font-mono"
              value={ips}
              onChange={(e) => setIps(e.target.value)}
            />
          )}
        </Field>
        {action.error ? (
          <ErrorDetails error={action.error} title={t("apiKeys.createFailed")} />
        ) : null}
        <DialogActions>
          <Button variant="outline" aria-disabled={action.pending || undefined} onClick={close}>
            {t("common.cancel")}
          </Button>
          <Button type="submit" aria-disabled={action.pending || undefined}>
            {action.pending ? t("common.working") : t("apiKeys.createSubmit")}
          </Button>
        </DialogActions>
      </form>
    </Dialog>
  );
}
