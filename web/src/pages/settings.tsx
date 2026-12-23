import { zodResolver } from "@hookform/resolvers/zod";
import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { useTranslation } from "react-i18next";
import { z } from "zod";
import { ConfirmDialog } from "@/components/confirm-dialog";
import { DateTime } from "@/components/date-time";
import { ErrorDetails } from "@/components/error-details";
import { PageHeader } from "@/components/page-header";
import { PagedList } from "@/components/paged-list";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Table, Td, Th } from "@/components/ui/table";
import { ApiError } from "@/lib/api";
import {
  changePassword,
  fetchLoginSessions,
  type LoginSession,
  revokeLoginSession,
  revokeOtherLoginSessions,
} from "@/lib/auth";
import { translateFieldError } from "@/lib/form";
import { weakPasswordMessage } from "@/lib/labels";
import { usePagedQuery } from "@/lib/paging";
import { authKeys } from "@/lib/session";
import { useAction } from "@/lib/use-action";

export function SettingsPage() {
  const { t } = useTranslation();
  return (
    <div className="flex flex-col gap-6">
      <PageHeader title={t("nav.settings")} description={t("settings.description")} />
      <PasswordCard />
      <Card>
        <CardHeader>
          <CardTitle>{t("settings.moreSignIn")}</CardTitle>
          <CardDescription>{t("settings.moreSignInNotAvailable")}</CardDescription>
        </CardHeader>
      </Card>
      <SessionsSection />
    </div>
  );
}

export const passwordSchema = z
  .object({
    current: z.string().min(1, { message: "login.errors.passwordRequired" }),
    next: z.string().min(1, { message: "password.newRequired" }),
    confirm: z.string(),
  })
  .refine((v) => v.next === v.confirm, { path: ["confirm"], message: "password.mismatch" });

type PasswordValues = z.infer<typeof passwordSchema>;

function PasswordCard() {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const action = useAction(changePassword);
  const [saved, setSaved] = useState(false);
  const {
    register,
    handleSubmit,
    reset,
    formState: { errors },
  } = useForm<PasswordValues>({
    resolver: zodResolver(passwordSchema),
    defaultValues: { current: "", next: "", confirm: "" },
  });

  const onSubmit = async (values: PasswordValues) => {
    setSaved(false);
    const result = await action.run({
      current_password: values.current,
      new_password: values.next,
    });
    if (!result.ok) return;
    reset();
    setSaved(true);
    void queryClient.invalidateQueries({ queryKey: authKeys.sessions });
  };

  const weak = weakPasswordMessage(t, action.error);
  const wrongCurrent =
    action.error instanceof ApiError && action.error.code === "INVALID_CREDENTIALS"
      ? t("password.currentWrong")
      : null;

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("password.title")}</CardTitle>
        <CardDescription>{t("password.description")}</CardDescription>
      </CardHeader>
      <CardContent>
        <form noValidate onSubmit={handleSubmit(onSubmit)} className="flex max-w-sm flex-col gap-4">
          <Field
            label={t("password.current")}
            error={translateFieldError(t, errors.current?.message) ?? wrongCurrent ?? undefined}
          >
            {(control) => (
              <Input
                {...control}
                type="password"
                autoComplete="current-password"
                {...register("current")}
              />
            )}
          </Field>
          <Field
            label={t("password.new")}
            hint={t("password.hint")}
            error={translateFieldError(t, errors.next?.message) ?? weak ?? undefined}
          >
            {(control) => (
              <Input
                {...control}
                type="password"
                autoComplete="new-password"
                {...register("next")}
              />
            )}
          </Field>
          <Field
            label={t("password.confirm")}
            error={translateFieldError(t, errors.confirm?.message)}
          >
            {(control) => (
              <Input
                {...control}
                type="password"
                autoComplete="new-password"
                {...register("confirm")}
              />
            )}
          </Field>
          <Button type="submit" className="self-start" aria-disabled={action.pending || undefined}>
            {action.pending ? t("common.working") : t("password.submit")}
          </Button>
          {saved ? <Alert tone="success">{t("password.saved")}</Alert> : null}
          {weak || wrongCurrent ? (
            <Alert tone="error">{weak ?? wrongCurrent}</Alert>
          ) : action.error ? (
            <ErrorDetails error={action.error} title={t("password.failed")} />
          ) : null}
        </form>
      </CardContent>
    </Card>
  );
}

function SessionsSection() {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const query = usePagedQuery(authKeys.sessions, fetchLoginSessions);
  const [dialog, setDialog] = useState<LoginSession | "others" | null>(null);
  const [revoked, setRevoked] = useState<number | null>(null);
  const close = () => setDialog(null);
  const refresh = () => queryClient.invalidateQueries({ queryKey: authKeys.sessions });
  const deviceName = (session: LoginSession) => session.device || t("sessions.unknownDevice");

  return (
    <section aria-labelledby="login-sessions-title" className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="login-sessions-title" className="text-base font-semibold">
            {t("sessions.title")}
          </h2>
          <p className="text-sm text-muted-foreground">{t("sessions.description")}</p>
        </div>
        <Button variant="outline" size="sm" onClick={() => setDialog("others")}>
          {t("sessions.revokeOthers")}
        </Button>
      </div>
      {revoked !== null ? (
        <Alert tone="success">{t("sessions.revokedCount", { count: revoked })}</Alert>
      ) : null}
      <PagedList query={query} empty={t("sessions.empty")}>
        {(sessions) => (
          <Table label={t("sessions.title")}>
            <thead>
              <tr>
                <Th>{t("sessions.device")}</Th>
                <Th>{t("common.ip")}</Th>
                <Th>{t("sessions.lastSeen")}</Th>
                <Th>{t("sessions.signedIn")}</Th>
                <Th>{t("common.actions")}</Th>
              </tr>
            </thead>
            <tbody>
              {sessions.map((session) => (
                <tr key={session.id}>
                  <Td className="max-w-xs break-words">{deviceName(session)}</Td>
                  <Td className="font-mono text-xs">{session.ip ?? "-"}</Td>
                  <Td>
                    <DateTime value={session.last_seen_at} />
                  </Td>
                  <Td>
                    <DateTime value={session.created_at} />
                  </Td>
                  <Td>
                    {session.current ? (
                      <Badge tone="success">{t("sessions.current")}</Badge>
                    ) : (
                      <Button
                        variant="outline"
                        size="sm"
                        aria-label={t("sessions.revokeNamed", { device: deviceName(session) })}
                        onClick={() => setDialog(session)}
                      >
                        {t("sessions.revoke")}
                      </Button>
                    )}
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </PagedList>
      {dialog === "others" ? (
        <ConfirmDialog
          title={t("sessions.revokeOthers")}
          description={t("sessions.revokeOthersDescription")}
          confirmLabel={t("sessions.revoke")}
          onConfirm={async () => {
            const result = await revokeOtherLoginSessions();
            await refresh();
            return result;
          }}
          onSuccess={(result) => {
            setRevoked(result.revoked);
            close();
          }}
          onClose={close}
        />
      ) : dialog ? (
        <ConfirmDialog
          title={t("sessions.revokeNamed", { device: deviceName(dialog) })}
          description={t("sessions.revokeDescription")}
          confirmLabel={t("sessions.revoke")}
          onConfirm={async () => {
            await revokeLoginSession(dialog.id);
            await refresh();
          }}
          onClose={close}
        />
      ) : null}
    </section>
  );
}
