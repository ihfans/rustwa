import { useTranslation } from "react-i18next";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

/** Node.js example. The signature covers the body exactly as received. */
export const SIGNATURE_EXAMPLE = `import { createHmac, timingSafeEqual } from "node:crypto";

export function isFromRustWa(headers, rawBody, secret) {
  const timestamp = headers["x-rustwa-timestamp"];
  const age = Math.abs(Date.now() / 1000 - Number(timestamp));
  if (!(age <= 300)) return false;

  const signed = \`\${timestamp}.\${headers["x-rustwa-event-id"]}.\${rawBody}\`;
  const hex = createHmac("sha256", secret).update(signed).digest("hex");
  const expected = Buffer.from(\`v1=\${hex}\`);

  return String(headers["x-rustwa-signature"]).split(",").some((value) => {
    const given = Buffer.from(value.trim());
    return given.length === expected.length && timingSafeEqual(given, expected);
  });
}
`;

export function WebhookSignatureHelp() {
  const { t } = useTranslation();
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("webhooks.signature.title")}</CardTitle>
        <CardDescription>{t("webhooks.signature.description")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 text-sm">
        <ul className="list-disc ps-5">
          <li>{t("webhooks.signature.key")}</li>
          <li>{t("webhooks.signature.raw")}</li>
          <li>{t("webhooks.signature.age")}</li>
          <li>{t("webhooks.signature.two")}</li>
          <li>{t("webhooks.signature.repeat")}</li>
        </ul>
        <details>
          <summary className="cursor-pointer font-medium">
            {t("webhooks.signature.example")}
          </summary>
          <pre dir="ltr" className="mt-2 overflow-x-auto rounded-md border bg-muted p-3 text-xs">
            <code>{SIGNATURE_EXAMPLE}</code>
          </pre>
        </details>
      </CardContent>
    </Card>
  );
}
