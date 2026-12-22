import { Construction } from "lucide-react";
import { useTranslation } from "react-i18next";

export function ComingSoon({ title }: { title: string }) {
  const { t } = useTranslation();
  return (
    <div className="flex flex-col gap-4">
      <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
      <div className="flex flex-col items-center gap-3 rounded-lg border border-dashed bg-card px-6 py-12 text-center">
        <Construction aria-hidden="true" className="size-8 text-muted-foreground" />
        <p className="text-lg font-medium">{t("comingSoon.title")}</p>
        <p className="max-w-md text-sm text-muted-foreground">
          {t("comingSoon.description", { module: title })}
        </p>
      </div>
    </div>
  );
}
