import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation } from "@tanstack/react-query";
import { useId } from "react";
import { useForm } from "react-hook-form";
import { useTranslation } from "react-i18next";
import { z } from "zod";
import { ErrorDetails } from "@/components/error-details";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { translateFieldError } from "@/lib/form";
import { verifySetupToken } from "@/lib/system";

export const setupSchema = z.object({
  token: z
    .string()
    .trim()
    .min(1, { message: "setup.errors.tokenRequired" })
    .max(512, { message: "setup.errors.tokenTooLong" }),
});

type SetupInput = z.input<typeof setupSchema>;
type SetupOutput = z.output<typeof setupSchema>;

/**
 * Initial setup: the instance is locked until the one-time setup
 * token printed in the server log is verified via POST /v1/setup/verify.
 * Next steps (create first platform owner + passkey) arrive in Fase 2.
 */
export function SetupPage() {
  const { t } = useTranslation();
  const tokenId = useId();
  const mutation = useMutation({ mutationFn: (v: SetupOutput) => verifySetupToken(v.token) });
  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<SetupInput, unknown, SetupOutput>({ resolver: zodResolver(setupSchema) });

  const tokenError = translateFieldError(t, errors.token?.message);
  const describedBy = [`${tokenId}-hint`, tokenError ? `${tokenId}-error` : null]
    .filter(Boolean)
    .join(" ");

  return (
    <Card className="w-full max-w-md">
      <CardHeader>
        <CardTitle>
          <span className="text-xl">{t("setup.title")}</span>
        </CardTitle>
        <CardDescription>{t("setup.description")}</CardDescription>
      </CardHeader>
      <CardContent>
        <form
          noValidate
          onSubmit={handleSubmit((values) => mutation.mutate(values))}
          className="flex flex-col gap-4"
        >
          <div className="flex flex-col gap-2">
            <Label htmlFor={tokenId}>{t("setup.tokenLabel")}</Label>
            <Input
              id={tokenId}
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              className="font-mono"
              aria-invalid={tokenError ? true : undefined}
              aria-describedby={describedBy}
              {...register("token")}
            />
            <p id={`${tokenId}-hint`} className="text-xs text-muted-foreground">
              {t("setup.tokenHint")}
            </p>
            {tokenError ? (
              <p id={`${tokenId}-error`} className="text-sm text-destructive">
                {tokenError}
              </p>
            ) : null}
          </div>
          <Button type="submit" disabled={mutation.isPending}>
            {mutation.isPending ? t("setup.submitting") : t("setup.submit")}
          </Button>
          {mutation.isSuccess ? <Alert tone="success">{t("setup.success")}</Alert> : null}
          {mutation.isError ? (
            <ErrorDetails error={mutation.error} title={t("setup.failed")} />
          ) : null}
        </form>
      </CardContent>
    </Card>
  );
}
