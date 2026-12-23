import { zodResolver } from "@hookform/resolvers/zod";
import { useQueryClient } from "@tanstack/react-query";
import { Link, useRouter, useSearch } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { useTranslation } from "react-i18next";
import { z } from "zod";
import { ErrorDetails } from "@/components/error-details";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { ApiError } from "@/lib/api";
import { login } from "@/lib/auth";
import { translateFieldError } from "@/lib/form";
import { safeRedirectPath } from "@/lib/redirect";
import { adoptSession } from "@/lib/session";
import { useAction } from "@/lib/use-action";

export const loginSchema = z.object({
  email: z
    .string()
    .trim()
    .min(1, { message: "login.errors.emailRequired" })
    .pipe(z.email({ message: "login.errors.emailInvalid" })),
  password: z.string().min(1, { message: "login.errors.passwordRequired" }),
});

type LoginInput = z.input<typeof loginSchema>;
type LoginOutput = z.output<typeof loginSchema>;

/** Seconds left until `until` (epoch ms), updated every second. */
function useCountdown(until: number | null): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (until === null) return;
    setNow(Date.now());
    const timer = setInterval(() => {
      setNow(Date.now());
      if (Date.now() >= until) clearInterval(timer);
    }, 1_000);
    return () => clearInterval(timer);
  }, [until]);
  return until === null ? 0 : Math.max(0, Math.ceil((until - now) / 1_000));
}

export function LoginPage() {
  const { t } = useTranslation();
  const router = useRouter();
  const queryClient = useQueryClient();
  const search = useSearch({ from: "/public/login" });
  const action = useAction(login);
  const [blockedUntil, setBlockedUntil] = useState<number | null>(null);
  const waitSeconds = useCountdown(blockedUntil);
  const {
    register,
    handleSubmit,
    setFocus,
    resetField,
    formState: { errors },
  } = useForm<LoginInput, unknown, LoginOutput>({
    resolver: zodResolver(loginSchema),
    defaultValues: { email: "", password: "" },
  });

  const onSubmit = async (values: LoginOutput) => {
    if (waitSeconds > 0) return;
    const result = await action.run(values);
    if (result.ok) {
      adoptSession(queryClient, result.data);
      router.history.push(safeRedirectPath(search.redirect) ?? "/");
      return;
    }
    if (!(result.error instanceof ApiError)) return;
    if (result.error.code === "INVALID_CREDENTIALS") {
      resetField("password");
      setFocus("password");
    }
    if (result.error.code === "RATE_LIMITED" && result.error.retryAfterSeconds) {
      setBlockedUntil(Date.now() + result.error.retryAfterSeconds * 1_000);
    }
  };

  const code = action.error instanceof ApiError ? action.error.code : null;

  return (
    <Card className="w-full max-w-sm">
      <CardHeader>
        <CardTitle>
          <span className="text-xl">{t("login.title")}</span>
        </CardTitle>
        <CardDescription>{t("login.subtitle")}</CardDescription>
      </CardHeader>
      <CardContent>
        {search.reason === "expired" && !action.error ? (
          <Alert className="mb-4">{t("login.sessionExpired")}</Alert>
        ) : null}
        <form noValidate onSubmit={handleSubmit(onSubmit)} className="flex flex-col gap-4">
          <Field label={t("login.email")} error={translateFieldError(t, errors.email?.message)}>
            {(control) => (
              <Input
                {...control}
                type="email"
                autoComplete="username"
                inputMode="email"
                {...register("email")}
              />
            )}
          </Field>
          <Field
            label={t("login.password")}
            error={translateFieldError(t, errors.password?.message)}
          >
            {(control) => (
              <Input
                {...control}
                type="password"
                autoComplete="current-password"
                {...register("password")}
              />
            )}
          </Field>
          <Button
            type="submit"
            aria-disabled={action.pending || waitSeconds > 0 ? true : undefined}
          >
            {action.pending ? t("login.submitting") : t("login.submit")}
          </Button>
          {code === "INVALID_CREDENTIALS" ? (
            <Alert tone="error">{t("login.invalidCredentials")}</Alert>
          ) : code === "RATE_LIMITED" ? (
            <>
              <Alert tone="error">{t("login.rateLimited")}</Alert>
              {/* Outside the live region so the countdown is not read out every second. */}
              {waitSeconds > 0 ? (
                <p className="text-sm text-muted-foreground">
                  {t("login.waitSeconds", { count: waitSeconds })}
                </p>
              ) : null}
            </>
          ) : action.error ? (
            <ErrorDetails error={action.error} title={t("login.failed")} />
          ) : null}
        </form>
        <p className="mt-6 text-center text-xs text-muted-foreground">
          {t("login.methodsNotAvailable")}
        </p>
        <p className="mt-3 text-center text-sm text-muted-foreground">
          {t("login.needSetup")}{" "}
          <Link
            to="/setup"
            className="font-medium text-foreground underline underline-offset-2 focus-visible:outline-2 focus-visible:outline-ring"
          >
            {t("login.setupLink")}
          </Link>
        </p>
      </CardContent>
    </Card>
  );
}
