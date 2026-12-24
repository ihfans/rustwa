import { zodResolver } from "@hookform/resolvers/zod";
import { Link } from "@tanstack/react-router";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { useTranslation } from "react-i18next";
import { z } from "zod";
import { ErrorDetails } from "@/components/error-details";
import { NewPasswordFields } from "@/components/new-password-fields";
import { PublicCard } from "@/components/public-card";
import { Alert } from "@/components/ui/alert";
import { Button, buttonVariants } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { requestPasswordReset, resetPassword } from "@/lib/account-links";
import { ApiError } from "@/lib/api";
import { translateFieldError } from "@/lib/form";
import { weakPasswordMessage } from "@/lib/labels";
import { dropLinkToken, linkToken } from "@/lib/link-token";
import { useAction } from "@/lib/use-action";

const forgotSchema = z.object({
  email: z
    .string()
    .trim()
    .min(1, { message: "login.errors.emailRequired" })
    .pipe(z.email({ message: "login.errors.emailInvalid" })),
});

const resetSchema = z
  .object({
    password: z.string().min(1, { message: "login.errors.passwordRequired" }),
    confirm: z.string(),
  })
  .refine((v) => v.password === v.confirm, { path: ["confirm"], message: "password.mismatch" });

export function ForgotPasswordPage() {
  const { t } = useTranslation();
  const action = useAction(requestPasswordReset);
  const [sentTo, setSentTo] = useState<string | null>(null);
  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm({ resolver: zodResolver(forgotSchema), defaultValues: { email: "" } });

  return (
    <PublicCard
      title={t("passwordReset.forgotTitle")}
      description={t("passwordReset.forgotDescription")}
    >
      {sentTo ? (
        <Alert tone="success">{t("passwordReset.sent", { email: sentTo })}</Alert>
      ) : (
        <form
          noValidate
          onSubmit={handleSubmit(async ({ email }) => {
            if ((await action.run(email)).ok) setSentTo(email);
          })}
          className="flex flex-col gap-4"
        >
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
          <Button type="submit" aria-disabled={action.pending || undefined}>
            {action.pending ? t("common.working") : t("passwordReset.send")}
          </Button>
          {action.error ? <ErrorDetails error={action.error} /> : null}
        </form>
      )}
      <Link
        to="/login"
        className="mt-6 block text-center text-sm font-medium underline underline-offset-2 focus-visible:outline-2 focus-visible:outline-ring"
      >
        {t("passwordReset.backToLogin")}
      </Link>
    </PublicCard>
  );
}

/** Opened from the emailed link. A second factor is still asked for at sign-in. */
export function ResetPasswordPage() {
  const { t } = useTranslation();
  const token = linkToken("/reset-password");
  const [done, setDone] = useState(false);

  if (done) {
    return (
      <PublicCard
        title={t("passwordReset.doneTitle")}
        description={t("passwordReset.doneDescription")}
      >
        <Link to="/login" className={buttonVariants()}>
          {t("setup.goToLogin")}
        </Link>
      </PublicCard>
    );
  }
  if (!token) return <ResetLinkUnusable />;
  return (
    <ResetForm
      key={token}
      token={token}
      onDone={() => {
        dropLinkToken("/reset-password");
        setDone(true);
      }}
    />
  );
}

function ResetLinkUnusable() {
  const { t } = useTranslation();
  return (
    <PublicCard title={t("links.unusableTitle")} description={t("passwordReset.linkUnusable")}>
      <Link to="/forgot-password" className={buttonVariants()}>
        {t("passwordReset.requestAnother")}
      </Link>
    </PublicCard>
  );
}

function ResetForm({ token, onDone }: { token: string; onDone: () => void }) {
  const { t } = useTranslation();
  const action = useAction(resetPassword);
  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm({
    resolver: zodResolver(resetSchema),
    defaultValues: { password: "", confirm: "" },
  });
  if (action.error instanceof ApiError && action.error.code === "LINK_INVALID") {
    return <ResetLinkUnusable />;
  }
  const weak = weakPasswordMessage(t, action.error);
  return (
    <PublicCard title={t("passwordReset.title")} description={t("passwordReset.description")}>
      <form
        noValidate
        onSubmit={handleSubmit(async ({ password }) => {
          if ((await action.run(token, password)).ok) onDone();
        })}
        className="flex flex-col gap-4"
      >
        <NewPasswordFields
          label={t("password.new")}
          password={register("password")}
          confirm={register("confirm")}
          passwordError={errors.password?.message}
          confirmError={errors.confirm?.message}
          weak={weak}
        />
        <Button type="submit" aria-disabled={action.pending || undefined}>
          {action.pending ? t("common.working") : t("passwordReset.submit")}
        </Button>
        {weak ? (
          <Alert tone="error">{weak}</Alert>
        ) : action.error ? (
          <ErrorDetails error={action.error} />
        ) : null}
      </form>
    </PublicCard>
  );
}
