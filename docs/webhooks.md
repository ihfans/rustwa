# Webhooks

RustWa sends each event you subscribe to as an HTTPS `POST` with a JSON body, the same envelope as the event stream at `/v1/events`:

```json
{
  "id": "evt_01JFZ8Y3W1N4V9Q2K7T5M6R0AB",
  "type": "message.delivered",
  "version": 1,
  "tenant_id": "ten_01JFZ8Y3W1N4V9Q2K7T5M6R0AB",
  "session_id": "ses_01JFZ8Y3W1N4V9Q2K7T5M6R0AB",
  "occurred_at": "2026-12-24T10:00:00Z",
  "data": { "message_id": "msg_01JFZ8Y3W1N4V9Q2K7T5M6R0AB" }
}
```

Events about messages also carry the message as it is at the time of sending in `data.message`. Subscribing to them needs the `message.read` permission.

A message with a file has the ID and type of the file in `data.message.media`. Get the contents from `GET /v1/media/{id}/content`. If a received file could not be stored, `content.media_id` is `null` and `content.unavailable` says why: `too_large`, `unsupported_type`, `malware`, `quota_exceeded` or `not_stored`. Files come from strangers: treat them as untrusted.

## Delivery

- Answer with a 2xx status within 10 seconds. Redirects are not followed.
- Delivery is **at least once and in no particular order**. Use the event ID to ignore repetitions.
- Failed deliveries are repeated after 10 s, 30 s, 2 min, 10 min, 30 min, 2 h and 6 h. After that they are `FAILED` and can be repeated by hand.
- Changing the events of a webhook gives up waiting deliveries it no longer subscribes to (`NOT_SUBSCRIBED`), and they cannot be repeated by hand. Repeating a `message.*` delivery needs `message.read`.
- A workspace can have up to 100 webhooks.
- A webhook that only fails for 24 hours (at least 10 attempts) is disabled, a `webhook.failed` event is recorded, and an [alert](notifications.md) is sent.

## Verify the signature

| Header | Content |
| --- | --- |
| `X-RustWa-Event-Id`, `X-RustWa-Event-Type`, `X-RustWa-Event-Version` | The event |
| `X-RustWa-Delivery-Id` | This delivery |
| `X-RustWa-Timestamp` | Unix time in seconds |
| `X-RustWa-Signature` | `v1=` and the hex HMAC-SHA256 of `{timestamp}.{event id}.{raw body}` |

The key is the whole secret, including `whsec_`. While a rotated secret is still valid there are two signatures separated by a comma: accept either. Compare in constant time, use the raw body before parsing it, and refuse timestamps that are more than 5 minutes off.

```js
import { createHmac, timingSafeEqual } from "node:crypto";

export function isFromRustWa(headers, rawBody, secret) {
  const timestamp = headers["x-rustwa-timestamp"];
  if (!(Math.abs(Date.now() / 1000 - Number(timestamp)) <= 300)) return false;
  const expected = createHmac("sha256", secret)
    .update(`${timestamp}.${headers["x-rustwa-event-id"]}.`)
    .update(rawBody)
    .digest();
  return headers["x-rustwa-signature"].split(",").some((part) => {
    const given = Buffer.from(part.trim().replace(/^v1=/, ""), "hex");
    return given.length === expected.length && timingSafeEqual(given, expected);
  });
}
```

## Networks

Endpoints must resolve to public addresses only. `ADDRESS_NOT_ALLOWED` also stands for a host name that does not exist. On your own server, `RUSTWA_WEBHOOK_ALLOWED_PRIVATE_NETWORKS` opens private ranges; every workspace can then reach them. `RUSTWA_WEBHOOK_ALLOW_HTTP` permits plain HTTP, which is refused in production by default. Certificates must come from a public authority.
