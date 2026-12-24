import { useQuery } from "@tanstack/react-query";
import { type FormEvent, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { DateTime } from "@/components/date-time";
import { ErrorDetails } from "@/components/error-details";
import { ReportedErrorText } from "@/components/reported-error";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { uniqueMark } from "@/lib/refresh";
import { useCan } from "@/lib/session";
import {
  fetchMessage,
  type Message,
  normalizePhone,
  pollDelay,
  sendTextMessage,
  type WaSession,
} from "@/lib/sessions-api";
import { tenantKeys } from "@/lib/tenant-api";
import { useAction } from "@/lib/use-action";

const MAX_TEXT = 4_096;

/** How soon to ask again; statuses after SENT depend on the recipient. */
function pollEvery(status: string, live: boolean): number | false {
  if (["QUEUED", "PROCESSING", "ACCEPTED"].includes(status)) return live ? 10_000 : 2_000;
  if (["SENT", "DELIVERED", "UNKNOWN"].includes(status)) return live ? 60_000 : 10_000;
  return false;
}

export function TestMessageCard({
  tenantId,
  session,
  canSendText,
  live,
}: {
  tenantId: string;
  session: WaSession;
  canSendText: boolean;
  live: boolean;
}) {
  const { t } = useTranslation();
  const [to, setTo] = useState("");
  const [body, setBody] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [sent, setSent] = useState<Message | null>(null);
  const attempt = useRef<{ draft: string; key: string } | null>(null);
  const action = useAction(sendTextMessage);
  const phone = normalizePhone(to);
  const connected = session.status === "CONNECTED";

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setSubmitted(true);
    if (!phone || !body.trim()) return;
    // The same draft keeps its key until it was accepted, so trying again after a lost answer
    // cannot send it twice.
    const draft = JSON.stringify([phone, body]);
    if (attempt.current?.draft !== draft) attempt.current = { draft, key: uniqueMark() };
    const result = await action.run(session.id, { to: phone, body }, attempt.current.key);
    if (!result.ok) return;
    attempt.current = null;
    setSent(result.data);
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("testMessage.title")}</CardTitle>
        <CardDescription>
          {session.simulated ? t("testMessage.simulated") : t("testMessage.description")}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {!connected ? (
          <p className="text-sm">{t("testMessage.notConnected")}</p>
        ) : !canSendText ? (
          <p className="text-sm">{t("testMessage.notSupported")}</p>
        ) : (
          <form noValidate onSubmit={submit} className="flex flex-col gap-4">
            <Field
              label={t("testMessage.to")}
              hint={t("testMessage.toHint")}
              error={submitted && !phone ? t("testMessage.toInvalid") : undefined}
            >
              {(control) => (
                <Input
                  {...control}
                  type="tel"
                  dir="ltr"
                  autoComplete="off"
                  value={to}
                  onChange={(event) => setTo(event.target.value)}
                />
              )}
            </Field>
            <Field
              label={t("testMessage.body")}
              error={submitted && !body.trim() ? t("testMessage.bodyRequired") : undefined}
            >
              {(control) => (
                <textarea
                  {...control}
                  dir="auto"
                  rows={3}
                  maxLength={MAX_TEXT}
                  value={body}
                  onChange={(event) => setBody(event.target.value)}
                  className="w-full rounded-md border border-input bg-card px-3 py-2 text-sm aria-invalid:border-destructive"
                />
              )}
            </Field>
            {action.error ? (
              <>
                <ErrorDetails error={action.error} title={t("testMessage.failed")} />
                <p className="text-sm text-muted-foreground">{t("testMessage.retrySafe")}</p>
              </>
            ) : null}
            <Button
              type="submit"
              className="self-start"
              aria-disabled={action.pending || undefined}
            >
              {action.pending ? t("common.working") : t("testMessage.send")}
            </Button>
          </form>
        )}
        <div role="status">
          {sent ? (
            <SentMessage key={sent.id} tenantId={tenantId} initial={sent} live={live} />
          ) : null}
        </div>
      </CardContent>
    </Card>
  );
}

function SentMessage({
  tenantId,
  initial,
  live,
}: {
  tenantId: string;
  initial: Message;
  live: boolean;
}) {
  const { t } = useTranslation();
  const canRead = useCan()("message.read");
  const query = useQuery({
    queryKey: tenantKeys.message(tenantId, initial.id),
    queryFn: ({ signal }) => fetchMessage(initial.id, signal),
    enabled: canRead,
    refetchInterval: ({ state }) =>
      pollDelay(state.error, pollEvery(state.data?.status ?? initial.status, live)),
  });
  const message = query.data ?? initial;
  return (
    <Alert className="flex flex-col gap-1" role="presentation">
      <p>
        {t("testMessage.statusFor", { to: message.to ?? "" })}{" "}
        <strong>
          {
            t(`testMessage.statuses.${message.status}` as never, {
              defaultValue: message.status,
            }) as string
          }
        </strong>
      </p>
      <p className="text-muted-foreground">
        {t(`testMessage.statusHelp.${message.status}` as never, { defaultValue: "" }) as string}
      </p>
      {message.error ? <ReportedErrorText {...message.error} /> : null}
      {message.status === "QUEUED" && message.next_attempt_at && message.attempt_count > 0 ? (
        <p>
          {t("testMessage.nextAttempt")} <DateTime value={message.next_attempt_at} />
        </p>
      ) : null}
      {canRead ? null : <p>{t("testMessage.cannotFollow")}</p>}
      {query.error ? <p>{t("testMessage.followFailed")}</p> : null}
    </Alert>
  );
}
