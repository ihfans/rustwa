import { Circle } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

/**
 * Tenant home. Real data arrives with sessions/messages/campaigns
 * (Fase 4–6); until then show honest empty states, never fake numbers.
 */
export function HomePage() {
  const { t } = useTranslation();
  const cards = [
    t("home.cards.sessions"),
    t("home.cards.messagesToday"),
    t("home.cards.campaigns"),
    t("home.cards.quota"),
  ];
  const steps = [
    t("home.onboarding.connect"),
    t("home.onboarding.import"),
    t("home.onboarding.send"),
    t("home.onboarding.webhook"),
  ];
  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{t("home.title")}</h1>
        <p className="text-sm text-muted-foreground">{t("home.subtitle")}</p>
      </div>
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {cards.map((title) => (
          <Card key={title}>
            <CardHeader>
              <CardTitle className="text-sm">{title}</CardTitle>
            </CardHeader>
            <CardContent>
              <p className="text-sm text-muted-foreground">{t("home.noData")}</p>
            </CardContent>
          </Card>
        ))}
      </div>
      <Card>
        <CardHeader>
          <CardTitle>{t("home.onboarding.title")}</CardTitle>
        </CardHeader>
        <CardContent>
          <ol className="flex flex-col gap-2">
            {steps.map((step) => (
              <li key={step} className="flex items-center gap-2 text-sm">
                <Circle aria-hidden="true" className="size-4 text-muted-foreground" />
                {step}
              </li>
            ))}
          </ol>
        </CardContent>
      </Card>
    </div>
  );
}
