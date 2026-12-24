import { useQuery } from "@tanstack/react-query";
import type { TFunction } from "i18next";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { ConfirmDialog } from "@/components/confirm-dialog";
import { ErrorDetails } from "@/components/error-details";
import { OneTimeValueDialog } from "@/components/one-time-value-dialog";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { ApiError } from "@/lib/api";
import { useCan } from "@/lib/session";
import { tenantKeys } from "@/lib/tenant-api";
import {
  ALL_EVENTS,
  fetchWebhookEventTypes,
  includesMessages,
  type Webhook,
  type WebhookInput,
} from "@/lib/webhooks-api";

function isWebUrl(raw: string): boolean {
  try {
    return ["https:", "http:"].includes(new URL(raw).protocol);
  } catch {
    return false;
  }
}

/** Why the server refused the address; null for every other error. */
function urlProblem(t: TFunction, error: unknown): string | null {
  if (!(error instanceof ApiError) || error.code !== "VALIDATION_ERROR") return null;
  const reason = (error.details as { url?: unknown } | null | undefined)?.url;
  return typeof reason === "string"
    ? (t(`webhooks.urlProblems.${reason}` as never, { defaultValue: reason }) as string)
    : null;
}

/** Create a webhook, or edit the given one. The server decides which addresses it accepts. */
export function WebhookFormDialog<R>({
  tenantId,
  webhook,
  onSave,
  onSaved,
  onClose,
}: {
  tenantId: string;
  webhook?: Webhook;
  onSave: (input: WebhookInput) => Promise<R>;
  onSaved: (result: R) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const canReadMessages = useCan()("message.read");
  const types = useQuery({
    queryKey: tenantKeys.webhookEventTypes(tenantId),
    queryFn: ({ signal }) => fetchWebhookEventTypes(signal),
  });
  const [url, setUrl] = useState(webhook?.url ?? "");
  const [description, setDescription] = useState(webhook?.description ?? "");
  const [events, setEvents] = useState<string[]>(webhook?.events ?? []);
  const [submitted, setSubmitted] = useState(false);
  const all = events.includes(ALL_EVENTS);
  const input = { url: url.trim(), description: description.trim(), events };
  const urlValid = isWebUrl(input.url);
  // Keep a subscription visible that this server no longer lists.
  const choices = [...new Set([...(types.data ?? []), ...events])].filter((e) => e !== ALL_EVENTS);
  const toggle = (event: string, on: boolean) =>
    setEvents((current) => (on ? [...current, event] : current.filter((e) => e !== event)));

  return (
    <ConfirmDialog
      title={webhook ? t("webhooks.edit") : t("webhooks.create")}
      confirmLabel={webhook ? t("common.save") : t("webhooks.createSubmit")}
      destructive={false}
      validate={() => {
        setSubmitted(true);
        return urlValid && events.length > 0;
      }}
      showsError={(error) => urlProblem(t, error) !== null}
      onConfirm={() => onSave(input)}
      onSuccess={onSaved}
      onClose={onClose}
    >
      {(error) => (
        <div className="flex flex-col gap-4">
          <Field
            label={t("webhooks.url")}
            hint={t("webhooks.urlHint")}
            error={
              submitted && !urlValid
                ? t("webhooks.urlInvalid")
                : (urlProblem(t, error) ?? undefined)
            }
          >
            {(control) => (
              <Input
                {...control}
                data-autofocus
                type="url"
                dir="ltr"
                autoComplete="off"
                spellCheck={false}
                maxLength={2048}
                value={url}
                onChange={(event) => setUrl(event.target.value)}
              />
            )}
          </Field>
          <Field label={t("webhooks.descriptionOptional")}>
            {(control) => (
              <Input
                {...control}
                autoComplete="off"
                maxLength={200}
                value={description}
                onChange={(event) => setDescription(event.target.value)}
              />
            )}
          </Field>
          <fieldset aria-describedby="webhook-events-hint">
            <legend className="text-sm font-medium">{t("webhooks.events")}</legend>
            <p id="webhook-events-hint" className="mt-1 text-xs text-muted-foreground">
              {canReadMessages ? t("webhooks.eventsHint") : t("webhooks.eventsNoMessages")}
            </p>
            {types.error ? <ErrorDetails error={types.error} /> : null}
            <div className="mt-2 grid max-h-56 gap-1 overflow-y-auto rounded-md border p-2">
              {[ALL_EVENTS, ...choices].map((event) => {
                const checked = events.includes(event);
                return (
                  <label key={event} className="flex items-start gap-2 rounded px-1 py-1 text-sm">
                    <input
                      type="checkbox"
                      className="mt-0.5 size-4 accent-primary"
                      checked={checked || (all && event !== ALL_EVENTS)}
                      disabled={
                        (all && event !== ALL_EVENTS) ||
                        (!checked && !canReadMessages && includesMessages(event))
                      }
                      onChange={(e) =>
                        event === ALL_EVENTS
                          ? setEvents(e.target.checked ? [ALL_EVENTS] : [])
                          : toggle(event, e.target.checked)
                      }
                    />
                    {event === ALL_EVENTS ? t("webhooks.allEvents") : <code>{event}</code>}
                  </label>
                );
              })}
            </div>
            {submitted && events.length === 0 ? (
              <p role="alert" className="mt-2 text-sm text-destructive">
                {t("webhooks.eventsRequired")}
              </p>
            ) : null}
          </fieldset>
        </div>
      )}
    </ConfirmDialog>
  );
}

export function WebhookSecretDialog({ secret, onClose }: { secret: string; onClose: () => void }) {
  const { t } = useTranslation();
  return (
    <OneTimeValueDialog
      title={t("webhooks.secretTitle")}
      description={t("webhooks.secretDescription")}
      label={t("webhooks.secret")}
      value={secret}
      doneLabel={t("webhooks.secretSaved")}
      onClose={onClose}
    />
  );
}
