import { zodResolver } from "@hookform/resolvers/zod";
import { Link } from "@tanstack/react-router";
import { useId, useState } from "react";
import { useForm } from "react-hook-form";
import { useTranslation } from "react-i18next";
import { z } from "zod";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { translateFieldError } from "@/lib/form";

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

export function LoginPage() {
  const { t } = useTranslation();
  const ids = { email: useId(), password: useId() };
  const [notAvailable, setNotAvailable] = useState(false);
  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<LoginInput, unknown, LoginOutput>({ resolver: zodResolver(loginSchema) });

  const onSubmit = (_values: LoginOutput) => {
    // TODO(Fase 2): call the real login endpoint (Argon2id, httpOnly session
    // cookie + CSRF). Until then we must NOT pretend to succeed - no fake
    // success states: show an explicit "not available yet" message instead.
    setNotAvailable(true);
  };

  const emailError = translateFieldError(t, errors.email?.message);
  const passwordError = translateFieldError(t, errors.password?.message);

  return (
    <Card className="w-full max-w-sm">
      <CardHeader>
        <CardTitle>
          <span className="text-xl">{t("login.title")}</span>
        </CardTitle>
        <CardDescription>{t("login.subtitle")}</CardDescription>
      </CardHeader>
      <CardContent>
        <form noValidate onSubmit={handleSubmit(onSubmit)} className="flex flex-col gap-4">
          <div className="flex flex-col gap-2">
            <Label htmlFor={ids.email}>{t("login.email")}</Label>
            <Input
              id={ids.email}
              type="email"
              autoComplete="username"
              inputMode="email"
              aria-invalid={emailError ? true : undefined}
              aria-describedby={emailError ? `${ids.email}-error` : undefined}
              {...register("email")}
            />
            {emailError ? (
              <p id={`${ids.email}-error`} className="text-sm text-destructive">
                {emailError}
              </p>
            ) : null}
          </div>
          <div className="flex flex-col gap-2">
            <Label htmlFor={ids.password}>{t("login.password")}</Label>
            <Input
              id={ids.password}
              type="password"
              autoComplete="current-password"
              aria-invalid={passwordError ? true : undefined}
              aria-describedby={passwordError ? `${ids.password}-error` : undefined}
              {...register("password")}
            />
            {passwordError ? (
              <p id={`${ids.password}-error`} className="text-sm text-destructive">
                {passwordError}
              </p>
            ) : null}
          </div>
          <Button type="submit">{t("login.submit")}</Button>
          {notAvailable ? <Alert tone="info">{t("login.notAvailable")}</Alert> : null}
        </form>
        <p className="mt-6 text-center text-sm text-muted-foreground">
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
