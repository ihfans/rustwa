import type { TFunction } from "i18next";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { ConfirmDialog } from "@/components/confirm-dialog";
import { Alert } from "@/components/ui/alert";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { ApiError } from "@/lib/api";
import { notificationEventLabel } from "@/lib/labels";
import {
  type ChannelConfig,
  type ChannelType,
  createChannel,
  NOTIFICATION_EVENTS,
  type NotificationChannel,
  updateChannel,
} from "@/lib/notifications-api";

/** Errors that mean this server is not set up for the channel type; null for all others. */
function setupProblem(t: TFunction, type: ChannelType, error: unknown): string | null {
  if (!(error instanceof ApiError)) return null;
  if (type === "email" && error.code === "CAPABILITY_NOT_SUPPORTED") {
    return t("notificationChannels.noMailServer");
  }
  if (type === "telegram" && error.code === "SERVICE_UNAVAILABLE") {
    return t("notificationChannels.noTelegram");
  }
  return null;
}

/** Destination fields. The bot token is dropped as soon as it was submitted, also on failure. */
function useDestination(type: ChannelType) {
  const [address, setAddress] = useState("");
  const [token, setToken] = useState("");
  const [chatId, setChatId] = useState("");
  const email = type === "email";
  const addressValid = /^[^\s@]+@[^\s@]+$/.test(address.trim());
  const config: ChannelConfig = email
    ? { address: address.trim() }
    : { bot_token: token.trim(), chat_id: chatId.trim() };
  return {
    type,
    address,
    setAddress,
    token,
    setToken,
    chatId,
    setChatId,
    addressValid,
    valid: email ? addressValid : token.trim() !== "" && chatId.trim() !== "",
    async submit(send: (config: ChannelConfig) => Promise<void>) {
      try {
        await send(config);
      } finally {
        setToken("");
      }
    },
  };
}

function DestinationFields({
  destination,
  submitted,
  autoFocus = false,
}: {
  destination: ReturnType<typeof useDestination>;
  submitted: boolean;
  autoFocus?: boolean;
}) {
  const { t } = useTranslation();
  const focus = { "data-autofocus": autoFocus ? true : undefined };
  if (destination.type === "email") {
    return (
      <Field
        label={t("notificationChannels.address")}
        error={
          submitted && !destination.addressValid
            ? t("notificationChannels.addressInvalid")
            : undefined
        }
      >
        {(control) => (
          <Input
            {...control}
            {...focus}
            type="email"
            dir="ltr"
            autoComplete="off"
            value={destination.address}
            onChange={(event) => destination.setAddress(event.target.value)}
          />
        )}
      </Field>
    );
  }
  return (
    <>
      <div className="rounded-md border bg-muted px-4 py-3 text-sm">
        <p className="font-medium">{t("notificationChannels.telegramHelp.title")}</p>
        <ol className="mt-1 list-decimal ps-5">
          <li>{t("notificationChannels.telegramHelp.bot")}</li>
          <li>{t("notificationChannels.telegramHelp.start")}</li>
          <li>{t("notificationChannels.telegramHelp.chat")}</li>
        </ol>
      </div>
      <Field
        label={t("notificationChannels.botToken")}
        hint={t("notificationChannels.botTokenHint")}
        error={
          submitted && !destination.token.trim()
            ? t("notificationChannels.botTokenRequired")
            : undefined
        }
      >
        {(control) => (
          <Input
            {...control}
            {...focus}
            type="password"
            dir="ltr"
            autoComplete="new-password"
            value={destination.token}
            onChange={(event) => destination.setToken(event.target.value)}
          />
        )}
      </Field>
      <Field
        label={t("notificationChannels.chatId")}
        hint={t("notificationChannels.chatIdHint")}
        error={
          submitted && !destination.chatId.trim()
            ? t("notificationChannels.chatIdRequired")
            : undefined
        }
      >
        {(control) => (
          <Input
            {...control}
            dir="ltr"
            autoComplete="off"
            value={destination.chatId}
            onChange={(event) => destination.setChatId(event.target.value)}
          />
        )}
      </Field>
    </>
  );
}

function NameField({
  value,
  onChange,
  submitted,
}: {
  value: string;
  onChange: (value: string) => void;
  submitted: boolean;
}) {
  const { t } = useTranslation();
  return (
    <Field
      label={t("notificationChannels.name")}
      hint={t("notificationChannels.nameHint")}
      error={submitted && !value.trim() ? t("notificationChannels.nameRequired") : undefined}
    >
      {(control) => (
        <Input
          {...control}
          data-autofocus
          autoComplete="off"
          maxLength={100}
          value={value}
          onChange={(event) => onChange(event.target.value)}
        />
      )}
    </Field>
  );
}

function EventsField({
  value,
  onChange,
  submitted,
}: {
  value: string[];
  onChange: (value: string[]) => void;
  submitted: boolean;
}) {
  const { t } = useTranslation();
  // Keep a subscription visible that this version does not know.
  const choices = [...new Set<string>([...NOTIFICATION_EVENTS, ...value])];
  return (
    <fieldset>
      <legend className="text-sm font-medium">{t("notificationChannels.events")}</legend>
      <div className="mt-2 grid gap-1 rounded-md border p-2">
        {choices.map((event) => (
          <label key={event} className="flex items-start gap-2 rounded px-1 py-1 text-sm">
            <input
              type="checkbox"
              className="mt-0.5 size-4 accent-primary"
              checked={value.includes(event)}
              onChange={(e) =>
                onChange(e.target.checked ? [...value, event] : value.filter((v) => v !== event))
              }
            />
            {notificationEventLabel(t, event)}
          </label>
        ))}
      </div>
      {submitted && value.length === 0 ? (
        <p role="alert" className="mt-2 text-sm text-destructive">
          {t("notificationChannels.eventsRequired")}
        </p>
      ) : null}
    </fieldset>
  );
}

interface DialogProps {
  onSaved: () => void;
  onClose: () => void;
}

export function CreateChannelDialog({ onSaved, onClose }: DialogProps) {
  const { t } = useTranslation();
  const [name, setName] = useState("");
  const [type, setType] = useState<ChannelType>("email");
  const [events, setEvents] = useState<string[]>([...NOTIFICATION_EVENTS]);
  const [submitted, setSubmitted] = useState(false);
  const destination = useDestination(type);
  return (
    <ConfirmDialog
      title={t("notificationChannels.create")}
      confirmLabel={t("notificationChannels.createSubmit")}
      destructive={false}
      validate={() => {
        setSubmitted(true);
        return name.trim() !== "" && events.length > 0 && destination.valid;
      }}
      showsError={(error) => setupProblem(t, type, error) !== null}
      onConfirm={() =>
        destination.submit((config) => createChannel({ name: name.trim(), type, config, events }))
      }
      onSuccess={onSaved}
      onClose={onClose}
    >
      {(error) => {
        const problem = setupProblem(t, type, error);
        return (
          <div className="flex flex-col gap-4">
            <NameField value={name} onChange={setName} submitted={submitted} />
            <Field label={t("notificationChannels.type")}>
              {(control) => (
                <Select
                  {...control}
                  value={type}
                  onChange={(event) => {
                    setType(event.target.value as ChannelType);
                    setSubmitted(false);
                  }}
                >
                  <option value="email">{t("notificationChannels.types.email")}</option>
                  <option value="telegram">{t("notificationChannels.types.telegram")}</option>
                </Select>
              )}
            </Field>
            <DestinationFields destination={destination} submitted={submitted} />
            <EventsField value={events} onChange={setEvents} submitted={submitted} />
            {problem ? <Alert tone="error">{problem}</Alert> : null}
          </div>
        );
      }}
    </ConfirmDialog>
  );
}

/** Name and events only, so that saving needs no fresh identity check. */
export function EditChannelDialog({
  channel,
  onSaved,
  onClose,
}: DialogProps & { channel: NotificationChannel }) {
  const { t } = useTranslation();
  const [name, setName] = useState(channel.name);
  const [events, setEvents] = useState(channel.events);
  const [submitted, setSubmitted] = useState(false);
  const save = async () => {
    const sameEvents =
      events.length === channel.events.length &&
      events.every((event) => channel.events.includes(event));
    const changes = {
      ...(name.trim() === channel.name ? {} : { name: name.trim() }),
      ...(sameEvents ? {} : { events }),
    };
    if (Object.keys(changes).length > 0) await updateChannel(channel.id, changes);
  };
  return (
    <ConfirmDialog
      title={t("notificationChannels.editTitle")}
      confirmLabel={t("common.save")}
      destructive={false}
      validate={() => {
        setSubmitted(true);
        return name.trim() !== "" && events.length > 0;
      }}
      onConfirm={save}
      onSuccess={onSaved}
      onClose={onClose}
    >
      <div className="flex flex-col gap-4">
        <NameField value={name} onChange={setName} submitted={submitted} />
        <EventsField value={events} onChange={setEvents} submitted={submitted} />
      </div>
    </ConfirmDialog>
  );
}

/** The server never returns the full destination, so it can only be replaced as a whole. */
export function ReplaceDestinationDialog({
  channel,
  onSaved,
  onClose,
}: DialogProps & { channel: NotificationChannel }) {
  const { t } = useTranslation();
  const [submitted, setSubmitted] = useState(false);
  const destination = useDestination(channel.type);
  return (
    <ConfirmDialog
      title={t("notificationChannels.replaceTitle")}
      description={t("notificationChannels.replaceDescription", {
        destination: channel.destination,
      })}
      confirmLabel={t("common.save")}
      destructive={false}
      validate={() => {
        setSubmitted(true);
        return destination.valid;
      }}
      showsError={(error) => setupProblem(t, channel.type, error) !== null}
      onConfirm={() => destination.submit((config) => updateChannel(channel.id, { config }))}
      onSuccess={onSaved}
      onClose={onClose}
    >
      {(error) => {
        const problem = setupProblem(t, channel.type, error);
        return (
          <div className="flex flex-col gap-4">
            <DestinationFields destination={destination} submitted={submitted} autoFocus />
            {problem ? <Alert tone="error">{problem}</Alert> : null}
          </div>
        );
      }}
    </ConfirmDialog>
  );
}
