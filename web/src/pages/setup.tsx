import { zodResolver } from "@hookform/resolvers/zod";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useRouter } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { useTranslation } from "react-i18next";
import { z } from "zod";
import { ErrorDetails } from "@/components/error-details";
import { Alert } from "@/components/ui/alert";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { currentLanguage } from "@/i18n";
import { ApiError } from "@/lib/api";
import { setupAdmin } from "@/lib/auth";
import { translateFieldError } from "@/lib/form";
import { weakPasswordMessage } from "@/lib/labels";
import { adoptSession } from "@/lib/session";
import { fetchSetupStatus, systemKeys, verifySetupToken } from "@/lib/system";
import { useAction } from "@/lib/use-action";

export const setupSchema = z.object({
  token: z
    .string()
    .trim()
    .min(1, { message: "setup.errors.tokenRequired" })
    .max(256, { message: "setup.errors.tokenTooLong" }),
});

type SetupInput = z.input<typeof setupSchema>;
type SetupOutput = z.output<typeof setupSchema>;

export const setupAdminSchema = z
  .object({
    name: z.string().trim().min(1, { message: "setup.errors.nameRequired" }),
    email: z
      .string()
      .trim()
      .min(1, { message: "login.errors.emailRequired" })
      .pipe(z.email({ message: "login.errors.emailInvalid" })),
    tenant_name: z.string().trim().min(1, { message: "setup.errors.tenantNameRequired" }),
    password: z.string().min(1, { message: "login.errors.passwordRequired" }),
    confirm: z.string(),
  })
  .refine((v) => v.password === v.confirm, { path: ["confirm"], message: "password.mismatch" });

type AdminInput = z.input<typeof setupAdminSchema>;
type AdminOutput = z.output<typeof setupAdminSchema>;

/**
 * Initial setup in two steps: exchange the one-time token from the server log
 * for a short setup session, then create the first administrator. The setup
 * session token lives in component state only, never in storage or the URL.
 */
export function SetupPage() {
  const { t } = useTranslation();
  const [sessionToken, setSessionToken] = useState<string | null>(null);
  const [expired, setExpired] = useState(false);
  const [completed, setCompleted] = useState(false);
  // If the status cannot be read, the form still works: verifying a token on a
  // finished instance answers SETUP_ALREADY_COMPLETED.
  const status = useQuery({
    queryKey: systemKeys.setup,
    queryFn: ({ signal }) => fetchSetupStatus(signal),
    retry: false,
    staleTime: 0,
  });
  const onCompleted = () => setCompleted(true);

  if (completed || (!sessionToken && status.data?.setup_required === false)) {
    return <SetupCompleted />;
  }

  return (
    <Card className="w-full max-w-md">
      <CardHeader>
        <CardTitle>
          <span className="text-xl">{t("setup.title")}</span>
        </CardTitle>
        <CardDescription>
          {sessionToken ? t("setup.adminDescription") : t("setup.description")}
        </CardDescription>
      </CardHeader>
      <CardContent>
        {sessionToken ? (
          <AdminStep
            sessionToken={sessionToken}
            onCompleted={onCompleted}
            onSessionRejected={() => {
              setSessionToken(null);
              setExpired(true);
            }}
          />
        ) : status.isPending ? (
          <p role="status" className="text-sm text-muted-foreground">
            {t("common.loading")}
          </p>
        ) : (
          <>
            {expired ? (
              <Alert tone="error" className="mb-4">
                {t("setup.sessionExpired")}
              </Alert>
            ) : null}
            <TokenStep onVerified={setSessionToken} onCompleted={onCompleted} />
          </>
        )}
      </CardContent>
    </Card>
  );
}

function isAlreadyCompleted(error: unknown): boolean {
  return error instanceof ApiError && error.code === "SETUP_ALREADY_COMPLETED";
}

function SetupCompleted() {
  const { t } = useTranslation();
  return (
    <Card className="w-full max-w-md">
      <CardHeader>
        <CardTitle>
          <span className="text-xl">{t("setup.completedTitle")}</span>
        </CardTitle>
        <CardDescription>{t("setup.completedDescription")}</CardDescription>
      </CardHeader>
      <CardContent>
        <Link to="/login" className={buttonVariants()}>
          {t("setup.goToLogin")}
        </Link>
      </CardContent>
    </Card>
  );
}

function TokenStep({
  onVerified,
  onCompleted,
}: {
  onVerified: (sessionToken: string) => void;
  onCompleted: () => void;
}) {
  const { t } = useTranslation();
  const action = useAction(verifySetupToken);
  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<SetupInput, unknown, SetupOutput>({ resolver: zodResolver(setupSchema) });

  return (
    <form
      noValidate
      onSubmit={handleSubmit(async ({ token }) => {
        const result = await action.run(token);
        if (result.ok) onVerified(result.data.setup_session_token);
        else if (isAlreadyCompleted(result.error)) onCompleted();
      })}
      className="flex flex-col gap-4"
    >
      <Field
        label={t("setup.tokenLabel")}
        hint={t("setup.tokenHint")}
        error={translateFieldError(t, errors.token?.message)}
      >
        {(control) => (
          <Input
            {...control}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            className="font-mono"
            {...register("token")}
          />
        )}
      </Field>
      <Button type="submit" aria-disabled={action.pending || undefined}>
        {action.pending ? t("setup.submitting") : t("setup.submit")}
      </Button>
      {action.error ? <ErrorDetails error={action.error} title={t("setup.failed")} /> : null}
    </form>
  );
}

function AdminStep({
  sessionToken,
  onCompleted,
  onSessionRejected,
}: {
  sessionToken: string;
  onCompleted: () => void;
  onSessionRejected: () => void;
}) {
  const { t } = useTranslation();
  const router = useRouter();
  const queryClient = useQueryClient();
  const action = useAction(setupAdmin);
  const {
    register,
    handleSubmit,
    setFocus,
    formState: { errors },
  } = useForm<AdminInput, unknown, AdminOutput>({ resolver: zodResolver(setupAdminSchema) });

  // The token form just disappeared: move focus to the first field of this step.
  useEffect(() => setFocus("name"), [setFocus]);

  const onSubmit = async ({ confirm: _confirm, ...values }: AdminOutput) => {
    const result = await action.run({
      ...values,
      setup_session_token: sessionToken,
      locale: currentLanguage(),
      timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    });
    if (result.ok) {
      adoptSession(queryClient, result.data);
      await router.navigate({ to: "/" });
      return;
    }
    if (isAlreadyCompleted(result.error)) {
      onCompleted();
    } else if (
      result.error instanceof ApiError &&
      ["SETUP_TOKEN_INVALID", "SETUP_TOKEN_EXPIRED"].includes(result.error.code)
    ) {
      onSessionRejected();
    }
  };

  const weakPassword = weakPasswordMessage(t, action.error);

  return (
    <form noValidate onSubmit={handleSubmit(onSubmit)} className="flex flex-col gap-4">
      <Alert tone="success">{t("setup.success")}</Alert>
      <Field label={t("setup.name")} error={translateFieldError(t, errors.name?.message)}>
        {(control) => <Input {...control} autoComplete="name" {...register("name")} />}
      </Field>
      <Field label={t("login.email")} error={translateFieldError(t, errors.email?.message)}>
        {(control) => (
          <Input {...control} type="email" autoComplete="username" {...register("email")} />
        )}
      </Field>
      <Field
        label={t("setup.tenantName")}
        hint={t("setup.tenantNameHint")}
        error={translateFieldError(t, errors.tenant_name?.message)}
      >
        {(control) => (
          <Input {...control} autoComplete="organization" {...register("tenant_name")} />
        )}
      </Field>
      <Field
        label={t("login.password")}
        hint={t("password.hint")}
        error={translateFieldError(t, errors.password?.message) ?? weakPassword ?? undefined}
      >
        {(control) => (
          <Input
            {...control}
            type="password"
            autoComplete="new-password"
            {...register("password")}
          />
        )}
      </Field>
      <Field label={t("password.confirm")} error={translateFieldError(t, errors.confirm?.message)}>
        {(control) => (
          <Input
            {...control}
            type="password"
            autoComplete="new-password"
            {...register("confirm")}
          />
        )}
      </Field>
      <Button type="submit" aria-disabled={action.pending || undefined}>
        {action.pending ? t("setup.creating") : t("setup.create")}
      </Button>
      {weakPassword ? (
        <Alert tone="error">{weakPassword}</Alert>
      ) : action.error ? (
        <ErrorDetails error={action.error} title={t("setup.createFailed")} />
      ) : null}
    </form>
  );
}
