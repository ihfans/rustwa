import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import { ArrowLeft } from "lucide-react";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { DateTime } from "@/components/date-time";
import { ErrorDetails } from "@/components/error-details";
import { PageHeader } from "@/components/page-header";
import { Alert } from "@/components/ui/alert";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { adminKeys, fetchTenant } from "@/lib/admin-api";
import { ApiError } from "@/lib/api";
import { useCan } from "@/lib/session";
import { QuotaPanel } from "./quota-panel";
import { TenantStatusBadge } from "./tenant-status-badge";

export function AdminTenantDetailPage() {
  const { tenantId } = useParams({ from: "/admin/tenants/$tenantId" });
  return <TenantDetail key={tenantId} tenantId={tenantId} />;
}

function TenantDetail({ tenantId }: { tenantId: string }) {
  const { t } = useTranslation();
  const can = useCan();
  const query = useQuery({
    queryKey: adminKeys.tenant(tenantId),
    queryFn: ({ signal }) => fetchTenant(tenantId, signal),
  });
  const tenant = query.data;

  let content: ReactNode;
  if (tenant) {
    content = (
      <>
        <PageHeader
          title={tenant.name}
          action={
            can("platform.security") ? (
              <Link
                to="/admin/audit"
                search={{ scope: tenant.id }}
                className={buttonVariants({ variant: "outline", size: "sm" })}
              >
                {t("adminTenants.viewAudit")}
              </Link>
            ) : null
          }
        />
        <Card>
          <CardContent className="pt-5">
            <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-sm">
              <Fact label={t("common.status")}>
                <TenantStatusBadge status={tenant.status} />
              </Fact>
              <Fact label={t("adminTenants.slug")}>{tenant.slug}</Fact>
              <Fact label={t("adminAudit.tenantId")}>
                <code className="text-xs">{tenant.id}</code>
              </Fact>
              <Fact label={t("adminTenants.members")}>{tenant.member_count}</Fact>
              <Fact label={t("adminTenants.region")}>
                {[tenant.country, tenant.default_timezone, tenant.default_locale]
                  .filter(Boolean)
                  .join(", ")}
              </Fact>
              <Fact label={t("common.created")}>
                <DateTime value={tenant.created_at} />
              </Fact>
            </dl>
          </CardContent>
        </Card>
        <QuotaPanel tenantId={tenant.id} />
      </>
    );
  } else if (query.error instanceof ApiError && query.error.code === "FORBIDDEN") {
    content = <Alert>{t("errors.noAccess")}</Alert>;
  } else if (query.error) {
    content = (
      <>
        <ErrorDetails error={query.error} title={t("adminTenants.detailFailed")} />
        <Button
          variant="outline"
          size="sm"
          className="self-start"
          onClick={() => void query.refetch()}
        >
          {t("common.retry")}
        </Button>
      </>
    );
  } else {
    content = (
      <p role="status" className="text-sm text-muted-foreground">
        {t("common.loading")}
      </p>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      <Link
        to="/admin/tenants"
        className="inline-flex items-center gap-1 self-start text-sm underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-ring"
      >
        <ArrowLeft aria-hidden="true" className="size-3.5 rtl:rotate-180" />
        {t("adminTenants.back")}
      </Link>
      {content}
    </div>
  );
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </>
  );
}
