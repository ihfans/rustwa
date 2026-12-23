import { useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { encode } from "uqr";
import { ConfirmDialog } from "@/components/confirm-dialog";
import { DateTime } from "@/components/date-time";
import { ErrorDetails } from "@/components/error-details";
import { RecoveryCodesDialog } from "@/components/recovery-codes-dialog";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogActions } from "@/components/ui/dialog";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { ApiError } from "@/lib/api";
import {
  addPasskey,
  confirmTotp,
  disableTotp,
  fetchMfaStatus,
  fetchPasskeyOptions,
  mfaKeys,
  type Passkey,
  removePasskey,
  replaceRecoveryCodes,
  startTotp,
  type TotpSetup,
} from "@/lib/mfa-api";
import { authKeys, useMe } from "@/lib/session";
import { useAction } from "@/lib/use-action";
import { PasskeyCancelledError, PasskeyExistsError, passkeysSupported } from "@/lib/webauthn";

type Open = "add-passkey" | "disable-totp" | "replace-codes" | { remove: Passkey } | null;

/** Passkeys, authenticator app, and recovery codes of the signed-in person. */
export function SecondFactorsCard() {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const me = useMe();
  const query = useQuery({
    queryKey: mfaKeys.status,
    queryFn: ({ signal }) => fetchMfaStatus(signal),
  });
  const [open, setOpen] = useState<Open>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [setup, setSetup] = useState<TotpSetup | null>(null);
  const start = useAction(startTotp);
  const close = () => setOpen(null);
  /** Factors decide what the session may do, so the session is re-read as well. */
  const refresh = () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey: mfaKeys.status }),
      queryClient.invalidateQueries({ queryKey: authKeys.me }),
      queryClient.invalidateQueries({ queryKey: authKeys.sessions }),
    ]);
  const status = query.data;
  const needsPasskey = (me?.platform_roles.length ?? 0) > 0 && me?.session.mfa_method !== "passkey";

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("mfa.title")}</CardTitle>
        <CardDescription>{t("mfa.description")}</CardDescription>
      </CardHeader>
      <CardContent>
        {query.error ? <ErrorDetails error={query.error} title={t("errors.loadFailed")} /> : null}
        {query.isPending ? <p role="status">{t("common.loading")}</p> : null}
        {status ? (
          <div className="flex flex-col gap-6">
            {needsPasskey ? <Alert>{t("mfa.platformNotice")}</Alert> : null}
            <section aria-labelledby="passkeys-title" className="flex flex-col gap-3">
              <h3 id="passkeys-title" className="font-medium">
                {t("mfa.passkeys")}
              </h3>
              <p className="text-sm text-muted-foreground">{t("mfa.passkeysDescription")}</p>
              {status.passkeys.length > 0 ? (
                <ul className="divide-y rounded-md border">
                  {status.passkeys.map((passkey) => (
                    <li
                      key={passkey.id}
                      className="flex flex-wrap items-center justify-between gap-2 px-3 py-2"
                    >
                      <div className="text-sm">
                        <span className="block font-medium break-words">{passkey.name}</span>
                        <span className="text-xs text-muted-foreground">
                          {t("mfa.lastUsed")}:{" "}
                          {passkey.last_used_at ? (
                            <DateTime value={passkey.last_used_at} />
                          ) : (
                            t("common.never")
                          )}
                        </span>
                      </div>
                      <Button
                        variant="outline"
                        size="sm"
                        aria-label={t("mfa.removeNamed", { name: passkey.name })}
                        onClick={() => setOpen({ remove: passkey })}
                      >
                        {t("mfa.remove")}
                      </Button>
                    </li>
                  ))}
                </ul>
              ) : null}
              {!status.passkey_available ? (
                <Alert>{t("mfa.passkeyUnavailable")}</Alert>
              ) : !passkeysSupported() ? (
                <Alert>{t("mfa.passkeyUnsupported")}</Alert>
              ) : (
                <Button
                  variant="outline"
                  className="self-start"
                  onClick={() => setOpen("add-passkey")}
                >
                  {t("mfa.addPasskey")}
                </Button>
              )}
            </section>
            {status.totp_available || status.totp_enabled ? (
              <section aria-labelledby="totp-title" className="flex flex-col gap-3">
                <div className="flex items-center gap-2">
                  <h3 id="totp-title" className="font-medium">
                    {t("mfa.totp")}
                  </h3>
                  {status.totp_enabled ? <Badge tone="success">{t("mfa.on")}</Badge> : null}
                </div>
                <p className="text-sm text-muted-foreground">{t("mfa.totpDescription")}</p>
                {status.totp_enabled ? (
                  <Button
                    variant="outline"
                    className="self-start"
                    onClick={() => setOpen("disable-totp")}
                  >
                    {t("mfa.totpDisable")}
                  </Button>
                ) : (
                  <Button
                    variant="outline"
                    className="self-start"
                    aria-disabled={start.pending || undefined}
                    onClick={async () => {
                      const result = await start.run();
                      if (result.ok) setSetup(result.data);
                    }}
                  >
                    {start.pending ? t("common.working") : t("mfa.totpEnable")}
                  </Button>
                )}
                {start.error ? (
                  <ErrorDetails error={start.error} title={t("errors.actionFailed")} />
                ) : null}
              </section>
            ) : null}
            {status.methods.length > 0 ? (
              <section aria-labelledby="recovery-title" className="flex flex-col gap-3">
                <h3 id="recovery-title" className="font-medium">
                  {t("mfa.recoveryCodes")}
                </h3>
                <p className="text-sm text-muted-foreground">
                  {t("mfa.recoveryLeft", { count: status.recovery_codes_left })}
                </p>
                <Button
                  variant="outline"
                  className="self-start"
                  onClick={() => setOpen("replace-codes")}
                >
                  {t("mfa.recoveryReplace")}
                </Button>
              </section>
            ) : null}
          </div>
        ) : null}
      </CardContent>
      {open === "add-passkey" ? (
        <AddPasskeyDialog
          onClose={close}
          onAdded={(added) => {
            close();
            setCodes(added);
            void refresh();
          }}
        />
      ) : open === "disable-totp" ? (
        <ConfirmDialog
          title={t("mfa.totpDisable")}
          description={t("mfa.removeDescription")}
          confirmLabel={t("mfa.totpDisable")}
          onConfirm={async () => {
            await disableTotp();
            await refresh();
          }}
          onClose={close}
        />
      ) : open === "replace-codes" ? (
        <ConfirmDialog
          title={t("mfa.recoveryReplace")}
          description={t("mfa.recoveryReplaceDescription")}
          confirmLabel={t("mfa.recoveryReplace")}
          onConfirm={replaceRecoveryCodes}
          onSuccess={(fresh) => {
            close();
            setCodes(fresh);
            void refresh();
          }}
          onClose={close}
        />
      ) : open ? (
        <ConfirmDialog
          title={t("mfa.removeNamed", { name: open.remove.name })}
          description={t("mfa.removeDescription")}
          confirmLabel={t("mfa.remove")}
          onConfirm={async () => {
            await removePasskey(open.remove.id);
            await refresh();
          }}
          onClose={close}
        />
      ) : null}
      {setup ? (
        <TotpDialog
          setup={setup}
          onClose={() => setSetup(null)}
          onEnabled={(fresh) => {
            setSetup(null);
            setCodes(fresh);
            void refresh();
          }}
        />
      ) : null}
      {codes ? <RecoveryCodesDialog codes={codes} onClose={() => setCodes(null)} /> : null}
    </Card>
  );
}

function AddPasskeyDialog({
  onAdded,
  onClose,
}: {
  onAdded: (codes: string[] | null) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [name, setName] = useState("");
  const options = useAction(fetchPasskeyOptions);
  const add = useAction(addPasskey);
  const pending = options.pending || add.pending;
  const error = options.error ?? add.error;
  const close = () => {
    if (!pending) onClose();
  };
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (pending) return;
    const fetched = await options.run();
    if (!fetched.ok) return;
    const result = await add.run(fetched.data, name.trim());
    if (result.ok) onAdded(result.data.recovery_codes);
  };
  return (
    <Dialog
      title={t("mfa.addPasskey")}
      description={t("mfa.addPasskeyDescription")}
      onClose={close}
    >
      <form noValidate className="flex flex-col gap-4" onSubmit={submit}>
        <Field label={t("mfa.passkeyName")} hint={t("mfa.passkeyNameHint")}>
          {(control) => (
            <Input
              {...control}
              data-autofocus
              autoComplete="off"
              maxLength={60}
              value={name}
              onChange={(event) => setName(event.target.value)}
            />
          )}
        </Field>
        {error instanceof PasskeyCancelledError ? (
          <Alert tone="error">{t("mfa.passkeyCancelled")}</Alert>
        ) : error instanceof PasskeyExistsError ? (
          <Alert tone="error">{t("mfa.passkeyExists")}</Alert>
        ) : error ? (
          <ErrorDetails error={error} title={t("errors.actionFailed")} />
        ) : null}
        <DialogActions>
          <Button variant="outline" aria-disabled={pending || undefined} onClick={close}>
            {t("common.cancel")}
          </Button>
          <Button type="submit" aria-disabled={pending || undefined}>
            {pending ? t("common.working") : t("mfa.continue")}
          </Button>
        </DialogActions>
      </form>
    </Dialog>
  );
}

/** Dark modules on white in both themes, because cameras expect that. */
function QrCode({ text, label }: { text: string; label: string }) {
  const { size, path } = useMemo(() => {
    const qr = encode(text, { border: 2 });
    const cells = qr.data.flatMap((row, y) =>
      row.map((dark, x) => (dark ? `M${x} ${y}h1v1h-1z` : "")),
    );
    return { size: qr.size, path: cells.join("") };
  }, [text]);
  return (
    <svg
      role="img"
      aria-label={label}
      viewBox={`0 0 ${size} ${size}`}
      shapeRendering="crispEdges"
      className="mx-auto size-48 rounded-md"
    >
      <rect width={size} height={size} fill="#fff" />
      <path d={path} fill="#000" />
    </svg>
  );
}

function TotpDialog({
  setup,
  onEnabled,
  onClose,
}: {
  setup: TotpSetup;
  onEnabled: (codes: string[] | null) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [code, setCode] = useState("");
  const [missing, setMissing] = useState(false);
  const action = useAction(confirmTotp);
  const wrong = action.error instanceof ApiError && action.error.code === "MFA_INVALID";
  const close = () => {
    if (!action.pending) onClose();
  };
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setMissing(code.trim() === "");
    if (code.trim() === "") return;
    const result = await action.run(code.trim());
    if (result.ok) onEnabled(result.data);
  };
  return (
    <Dialog title={t("mfa.totpEnable")} description={t("mfa.totpSetupDescription")} onClose={close}>
      <form noValidate className="flex flex-col gap-4" onSubmit={submit}>
        <QrCode text={setup.otpauth_url} label={t("mfa.qrLabel")} />
        <p className="text-sm">
          {t("mfa.totpManual")}{" "}
          <code className="font-mono break-all select-all">{setup.secret}</code>
        </p>
        <Field
          label={t("mfa.code")}
          hint={t("mfa.codeHint")}
          error={missing ? t("mfa.codeRequired") : wrong ? t("mfa.codeWrong") : undefined}
        >
          {(control) => (
            <Input
              {...control}
              data-autofocus
              autoComplete="one-time-code"
              inputMode="numeric"
              className="font-mono"
              value={code}
              onChange={(event) => setCode(event.target.value)}
            />
          )}
        </Field>
        {action.error && !wrong ? (
          <ErrorDetails error={action.error} title={t("errors.actionFailed")} />
        ) : null}
        <DialogActions>
          <Button variant="outline" aria-disabled={action.pending || undefined} onClick={close}>
            {t("common.cancel")}
          </Button>
          <Button type="submit" aria-disabled={action.pending || undefined}>
            {action.pending ? t("common.working") : t("mfa.turnOn")}
          </Button>
        </DialogActions>
      </form>
    </Dialog>
  );
}
