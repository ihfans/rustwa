import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { ErrorDetails } from "@/components/error-details";
import { QrCode } from "@/components/qr-code";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { fetchPairing, type PairingState, pollDelay } from "@/lib/sessions-api";
import { tenantKeys } from "@/lib/tenant-api";

const POLL_MS = 3_000;
/** More than any pairing QR code holds; also what a QR code can encode comfortably. */
const MAX_PAYLOAD = 2_000;

/** When to stop showing pairing data that was received at `receivedAt`. */
function hideAt(pairing: NonNullable<PairingState["pairing"]>, receivedAt: number): number {
  const expiresAt = Date.parse(pairing.expires_at);
  // The server only returns data that is valid now, so an earlier expiry means that this
  // computer's clock is ahead. Then trust the data until the next poll is overdue.
  return expiresAt > receivedAt ? expiresAt : receivedAt + 2 * POLL_MS;
}

/**
 * QR code or pairing code of a session that waits for a phone. The data links a phone, so it
 * leaves the query cache as soon as this is no longer on screen.
 */
export function PairingPanel({ tenantId, sessionId }: { tenantId: string; sessionId: string }) {
  const { t } = useTranslation();
  const query = useQuery({
    queryKey: [...tenantKeys.session(tenantId, sessionId), "pairing"],
    queryFn: ({ signal }) => fetchPairing(sessionId, signal),
    staleTime: 0,
    gcTime: 0,
    refetchInterval: ({ state }) => pollDelay(state.error, POLL_MS),
  });
  const pairing = query.data?.pairing ?? null;
  const deadline = pairing ? hideAt(pairing, query.dataUpdatedAt) : 0;
  const [expired, setExpired] = useState(0);
  useEffect(() => {
    if (deadline === 0) return;
    const timer = setTimeout(() => setExpired(deadline), Math.max(0, deadline - Date.now()));
    return () => clearTimeout(timer);
  }, [deadline]);
  const shown = pairing && expired !== deadline ? pairing : null;
  const tooLong = shown !== null && shown.payload.length > MAX_PAYLOAD;

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("waSessions.pairing.title")}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {query.error && !shown ? <ErrorDetails error={query.error} /> : null}
        {tooLong ? <p>{t("waSessions.pairing.unreadable")}</p> : null}
        {shown?.kind === "qr" && !tooLong ? (
          <>
            <QrCode text={shown.payload} label={t("waSessions.pairing.qrLabel")} />
            <p className="text-center text-sm text-muted-foreground">
              {t("waSessions.pairing.qrHelp")}
            </p>
          </>
        ) : null}
        {shown?.kind === "code" && !tooLong ? (
          <>
            <p className="text-center">
              <span className="sr-only">{t("waSessions.pairing.codeLabel")} </span>
              <code className="text-3xl font-semibold tracking-widest break-all">
                {shown.payload}
              </code>
            </p>
            <p className="text-center text-sm text-muted-foreground">
              {t("waSessions.pairing.codeHelp")}
            </p>
          </>
        ) : null}
        <p role="status" className="text-center text-sm text-muted-foreground">
          {shown ? t("waSessions.pairing.renews") : t("waSessions.pairing.waiting")}
        </p>
      </CardContent>
    </Card>
  );
}
