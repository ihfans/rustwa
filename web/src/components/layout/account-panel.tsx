import { Link } from "@tanstack/react-router";
import { LogOut, ShieldCheck } from "lucide-react";
import { useTranslation } from "react-i18next";
import { ErrorDetails } from "@/components/error-details";
import { Button, buttonVariants } from "@/components/ui/button";
import { useLogout, useMe } from "@/lib/session";
import { useAction } from "@/lib/use-action";
import { cn } from "@/lib/utils";

/** Signed-in user, admin panel link for platform staff, and sign-out. */
export function AccountPanel({ showAdminLink = false }: { showAdminLink?: boolean }) {
  const { t } = useTranslation();
  const me = useMe();
  const logout = useAction(useLogout());
  return (
    <div className="flex flex-col gap-2">
      {me ? (
        <p className="text-sm">
          <span className="block font-medium break-words">{me.user.name}</span>
          <span className="block text-xs break-all text-muted-foreground">{me.user.email}</span>
        </p>
      ) : null}
      {showAdminLink && me && me.platform_roles.length > 0 ? (
        <Link
          to="/admin"
          className={cn(buttonVariants({ variant: "outline", size: "sm" }), "justify-start")}
        >
          <ShieldCheck aria-hidden="true" />
          {t("admin.title")}
        </Link>
      ) : null}
      <Button
        variant="outline"
        size="sm"
        className="justify-start"
        aria-disabled={logout.pending || undefined}
        onClick={() => void logout.run()}
      >
        <LogOut aria-hidden="true" className="rtl:rotate-180" />
        {logout.pending ? t("account.signingOut") : t("account.signOut")}
      </Button>
      {logout.error ? (
        <ErrorDetails error={logout.error} title={t("account.signOutFailed")} />
      ) : null}
    </div>
  );
}
