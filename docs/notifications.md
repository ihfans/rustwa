# Notifications

RustWa tells you when a WhatsApp session needs attention. Alerts appear in the inbox (`GET /v1/notifications`, kept for 90 days) and can go to up to 20 email or Telegram channels per workspace.

| Event | Meaning |
| --- | --- |
| `session.disconnected` | A session that should be running has been offline for about 30 seconds |
| `session.action_required` | Somebody has to act, for example pair the phone again |
| `session.recovered` | The session has been back for about 30 seconds after an alert |
| `webhook.disabled` | A webhook was turned off after failing for too long |

Each incident gives one alert of a kind, also when the connection goes up and down or a worker dies. Disconnecting a session yourself gives none. Messages can arrive more than once or out of order.

## Channels

- **Telegram:** create a bot with @BotFather, add it to the chat, then create a channel with `bot_token` and `chat_id`. The token is stored encrypted and never returned. This needs a master key (`RUSTWA_MASTER_KEY_FILE`), and outgoing HTTPS to `api.telegram.org` from the `api` and `worker` processes.
- **Email:** needs `RUSTWA_SMTP_URL` and `RUSTWA_MAIL_FROM`.

`POST /v1/notification-channels/{id}/test` tries a channel. For email, `delivered` means handed to the queue; the result shows in `last_error` and `last_success_at`. Managing channels needs the `notification.manage` permission.

## Limits

- Worker processes produce the alerts. When all of them are down nobody does, so watch the workers from outside, for example through their health endpoint.
- Failed messages are repeated up to 15 times over about 3 hours.
- An outage that hits many sessions sends one message for each of them.
