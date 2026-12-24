import { zodResolver } from "@hookform/resolvers/zod";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useRouteContext, useRouter } from "@tanstack/react-router";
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
import { currentLanguage } from "@/i18n";
import {
  acceptInvitation,
  type InvitationInfo,
  lookupInvitation,
  registerInvited,
} from "@/lib/account-links";
import { ApiError } from "@/lib/api";
import type { Me } from "@/lib/auth";
import { translateFieldError } from "@/lib/form";
import { roleLabel, weakPasswordMessage } from "@/lib/labels";
import { dropLinkToken, linkToken } from "@/lib/link-token";
import { adoptSession, adoptTenant, authKeys, useLogout } from "@/lib/session";
import { useAction } from "@/lib/use-action";

const registerSchema = z
  .object({
    name: z.string().trim().min(1, { message: "setup.errors.nameRequired" }),
    password: z.string().min(1, { message: "login.errors.passwordRequired" }),
    confirm: z.string(),
  })
  .refine((v) => v.password === v.confirm, { path: ["confirm"], message: "password.mismatch" });

const isLinkInvalid = (error: unknown) =>
  error instanceof ApiError && error.code === "LINK_INVALID";

export function InvitePage() {
  const token = linkToken("/invite");
  return token ? <Invitation key={token} token={token} /> : <InvitationUnusable />;
}

function InvitationUnusable() {
  const { t } = useTranslation();
  return <PublicCard title={t("links.unusableTitle")} description={t("invite.linkUnusable")} />;
}

function Invitation({ token }: { token: string }) {
  const { t } = useTranslation();
  const router = useRouter();
  const queryClient = useQueryClient();
  const { signedIn } = useRouteContext({ from: "/public/invite" });
  const me = signedIn ? queryClient.getQueryData<Me>(authKeys.me) : undefined;
  const query = useQuery({
    queryKey: ["invitation-link", token],
    queryFn: ({ signal }) => lookupInvitation(token, signal),
    retry: false,
    staleTime: Number.POSITIVE_INFINITY,
    // The key holds the token: forget it together with the page.
    gcTime: 0,
  });

  if (query.isPending) {
    return (
      <p role="status" className="text-sm text-muted-foreground">
        {t("common.loading")}
      </p>
    );
  }
  if (query.error) {
    if (isLinkInvalid(query.error)) return <InvitationUnusable />;
    return (
      <PublicCard title={t("invite.failed")}>
        <ErrorDetails error={query.error} />
        <Button variant="outline" className="mt-4" onClick={() => void query.refetch()}>
          {t("common.retry")}
        </Button>
      </PublicCard>
    );
  }

  const info = query.data;
  const enter = async (joined: Me) => {
    dropLinkToken("/invite");
    if (me) adoptTenant(queryClient, undefined, joined);
    else adoptSession(queryClient, joined);
    await router.navigate({ to: "/" });
  };
  const reload = () => void query.refetch();

  return (
    <PublicCard
      title={t("invite.title", { tenant: info.tenant_name })}
      description={t("invite.description", {
        name: info.invited_by,
        role: roleLabel(t, info.role),
      })}
    >
      {me && me.user.email !== info.email ? (
        <OtherAccount info={info} me={me} />
      ) : me ? (
        <Join token={token} email={info.email} onJoined={enter} onStale={reload} />
      ) : info.account_exists ? (
        <div className="flex flex-col gap-4">
          <p className="text-sm">{t("invite.signInFirst", { email: info.email })}</p>
          <Link to="/login" search={{ redirect: "/invite" }} className={buttonVariants()}>
            {t("login.submit")}
          </Link>
        </div>
      ) : (
        <Register token={token} email={info.email} onJoined={enter} onStale={reload} />
      )}
    </PublicCard>
  );
}

function OtherAccount({ info, me }: { info: InvitationInfo; me: Me }) {
  const { t } = useTranslation();
  const router = useRouter();
  const logout = useLogout();
  const action = useAction(async () => {
    await logout();
    await router.navigate(
      info.account_exists ? { to: "/login", search: { redirect: "/invite" } } : { to: "/invite" },
    );
  });
  return (
    <div className="flex flex-col gap-4">
      <Alert>{t("invite.otherAccount", { invited: info.email, current: me.user.email })}</Alert>
      <Button aria-disabled={action.pending || undefined} onClick={() => void action.run()}>
        {t("invite.switchAccount")}
      </Button>
      {action.error ? <ErrorDetails error={action.error} /> : null}
    </div>
  );
}

interface JoinProps {
  token: string;
  email: string;
  onJoined: (me: Me) => Promise<void>;
  /** The invitation changed since it was looked up. */
  onStale: () => void;
}

function Join({ token, email, onJoined, onStale }: JoinProps) {
  const { t } = useTranslation();
  const action = useAction(acceptInvitation);
  return (
    <div className="flex flex-col gap-4">
      <p className="text-sm">{t("invite.joinAs", { email })}</p>
      <Button
        aria-disabled={action.pending || undefined}
        onClick={async () => {
          const result = await action.run(token);
          if (result.ok) await onJoined(result.data);
          else if (isLinkInvalid(result.error)) onStale();
        }}
      >
        {action.pending ? t("common.working") : t("invite.join")}
      </Button>
      {action.error ? <ErrorDetails error={action.error} title={t("invite.failed")} /> : null}
    </div>
  );
}

function Register({ token, email, onJoined, onStale }: JoinProps) {
  const { t } = useTranslation();
  const action = useAction(registerInvited);
  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm({
    resolver: zodResolver(registerSchema),
    defaultValues: { name: "", password: "", confirm: "" },
  });
  const weak = weakPasswordMessage(t, action.error);
  return (
    <form
      noValidate
      onSubmit={handleSubmit(async ({ name, password }) => {
        const result = await action.run({
          token,
          name,
          password,
          locale: currentLanguage(),
          timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
        });
        if (result.ok) await onJoined(result.data);
        else if (isLinkInvalid(result.error)) onStale();
      })}
      className="flex flex-col gap-4"
    >
      <Field label={t("login.email")}>
        {(control) => (
          <Input {...control} type="email" autoComplete="username" readOnly value={email} />
        )}
      </Field>
      <Field label={t("setup.name")} error={translateFieldError(t, errors.name?.message)}>
        {(control) => <Input {...control} autoComplete="name" {...register("name")} />}
      </Field>
      <NewPasswordFields
        label={t("login.password")}
        password={register("password")}
        confirm={register("confirm")}
        passwordError={errors.password?.message}
        confirmError={errors.confirm?.message}
        weak={weak}
      />
      <Button type="submit" aria-disabled={action.pending || undefined}>
        {action.pending ? t("common.working") : t("invite.createAccount")}
      </Button>
      {weak ? (
        <Alert tone="error">{weak}</Alert>
      ) : action.error ? (
        <ErrorDetails error={action.error} title={t("invite.failed")} />
      ) : null}
    </form>
  );
}
