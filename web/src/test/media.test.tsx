import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import { stubEventSource } from "./event-source";
import { mockFetch } from "./fetch";
import { renderAt } from "./render";
import { fail, makeMe, ok, sentHeader } from "./session";

const created = "2026-12-01T00:00:00Z";
const MIB = 1_024 * 1_024;
const status = {
  status: "CONNECTED",
  desired_state: "running",
  paired: true,
  last_error: null,
  retry_count: 0,
  next_retry_at: null,
  last_connected_at: null,
  last_disconnected_at: null,
};
const session = {
  ...status,
  id: "ses_1",
  name: "Shop",
  provider_type: "sandbox",
  simulated: true,
  phone_number: "+628111",
  created_at: created,
  updated_at: created,
};
const message = {
  id: "msg_1",
  session_id: "ses_1",
  to: "+6281234567890",
  status: "QUEUED",
  error: null,
  attempt_count: 0,
  next_attempt_at: null,
  updated_at: created,
};
const media = {
  id: "med_1",
  kind: "image",
  mime_type: "image/jpeg",
  size_bytes: 4,
  width: 1,
  height: 1,
  file_name: "café.JPG",
  available: true,
  created_at: created,
};

beforeEach(() => void stubEventSource());

async function open(routes: Parameters<typeof mockFetch>[0], capabilities: string[]) {
  const fetchMock = mockFetch({
    "GET /v1/sessions/ses_1": () => ok(session),
    "GET /v1/sessions/ses_1/status": () => ok({ ...status, capabilities }),
    "POST /v1/media": () => ok(media, {}, 201),
    "POST /v1/sessions/ses_1/messages": () => ok(message, {}, 202),
    ...routes,
  });
  const user = userEvent.setup();
  await renderAt("/sessions/ses_1", {
    me: makeMe({ permissions: ["session.read", "message.send"] }),
  });
  await user.type(await screen.findByLabelText("To"), "+6281234567890");
  const posts = (url: string) =>
    fetchMock.mock.calls.filter(([u, init]) => u === url && init?.method === "POST");
  return { user, posts };
}
const BOTH = ["send_text", "send_media"];
const photo = () => new File(["data"], "café.JPG", { type: "" });
const sentBodies = (posts: (url: string) => unknown[][]) =>
  posts("/v1/sessions/ses_1/messages").map((call) =>
    JSON.parse(String((call[1] as RequestInit).body)),
  );

describe("test message with a file", () => {
  it("uploads the raw file once and sends it, also when sending is repeated", async () => {
    let lost = true;
    const { user, posts } = await open(
      {
        "POST /v1/sessions/ses_1/messages": () => {
          if (lost) throw new TypeError("connection reset");
          return ok(message, {}, 202);
        },
      },
      BOTH,
    );
    const file = photo();
    await user.upload(screen.getByLabelText("File (optional)"), file);
    await user.click(screen.getByRole("button", { name: "Send" }));
    expect(await screen.findByText(/it will not go out twice/)).toBeInTheDocument();
    lost = false;
    await user.click(screen.getByRole("button", { name: "Send" }));
    expect(await screen.findByText("Waiting")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Caption (optional)"), "Menu");
    await user.click(screen.getByRole("button", { name: "Send" }));
    await waitFor(() => expect(posts("/v1/sessions/ses_1/messages")).toHaveLength(3));

    expect(posts("/v1/media")).toHaveLength(1);
    const init = posts("/v1/media")[0]?.[1];
    expect(init?.body).toBe(file);
    // The browser gave no type, so it comes from the name.
    expect(sentHeader(init, "Content-Type")).toBe("image/jpeg");
    expect(sentHeader(init, "X-RustWa-File-Name")).toBe("caf%C3%A9.JPG");
    const content = { type: "media", media_id: "med_1", caption: null, send_as: null };
    expect(sentBodies(posts)).toEqual([
      { to: "+6281234567890", content },
      { to: "+6281234567890", content },
      { to: "+6281234567890", content: { ...content, caption: "Menu" } },
    ]);
    const keys = posts("/v1/sessions/ses_1/messages").map(([, sent]) =>
      sentHeader(sent, "Idempotency-Key"),
    );
    expect(keys[1]).toBe(keys[0]);
    expect(keys[2]).not.toBe(keys[0]);
  });

  it("checks type and size before uploading, and can go back to text", async () => {
    const { user, posts } = await open({}, BOTH);
    await user.click(screen.getByRole("button", { name: "Send" }));
    expect(screen.getByText("Write a message or choose a file.")).toBeInTheDocument();
    const input = screen.getByLabelText("File (optional)");
    const choose = (file: File) => fireEvent.change(input, { target: { files: [file] } });
    const sized = (size: number) => {
      const file = new File(["x"], "clip.mp4", { type: "video/mp4" });
      Object.defineProperty(file, "size", { value: size });
      return file;
    };
    const send = () => user.click(screen.getByRole("button", { name: "Send" }));
    choose(new File(["x"], "setup.exe", { type: "application/x-msdownload" }));
    await send();
    expect(input).toHaveAccessibleDescription(/Files of this type cannot be sent/);
    choose(sized(16 * MIB + 1));
    await send();
    expect(input).toHaveAccessibleDescription(/larger than 16 MiB/);
    choose(sized(0));
    await send();
    expect(input).toHaveAccessibleDescription(/This file is empty/);
    choose(sized(16 * MIB));
    expect(input).toBeValid();
    expect(posts("/v1/media")).toHaveLength(0);

    await user.click(screen.getByRole("button", { name: "Remove file" }));
    await user.type(screen.getByLabelText("Message"), "Hello");
    await send();
    expect(await screen.findByText("Waiting")).toBeInTheDocument();
    expect(posts("/v1/media")).toHaveLength(0);
    expect(sentBodies(posts)[0].content).toEqual({ type: "text", body: "Hello" });
  });

  it.each([
    [413, "PAYLOAD_TOO_LARGE", {}, /larger than this server allows/],
    [415, "UNSUPPORTED_MEDIA_TYPE", { reason: "type_mismatch" }, /does not match its type/],
    [415, "UNSUPPORTED_MEDIA_TYPE", { reason: "unsupported_type" }, /cannot be sent/],
    [422, "VALIDATION_ERROR", { file: "malware" }, /virus scan/],
    [422, "VALIDATION_ERROR", { file: "too_many_pixels" }, /too many pixels/],
    [429, "QUOTA_EXCEEDED", { quota: "max_media_bytes" }, /media storage .* is full/],
  ])("explains a refused upload: %i %s %o", async (code, name, details, text) => {
    const { user, posts } = await open({ "POST /v1/media": () => fail(code, name, details) }, BOTH);
    const input = screen.getByLabelText("File (optional)");
    await user.upload(input, photo());
    await user.click(screen.getByRole("button", { name: "Send" }));
    await waitFor(() => expect(input).toHaveAccessibleDescription(text));
    expect(posts("/v1/sessions/ses_1/messages")).toHaveLength(0);
    // Another file is a new question.
    await user.upload(input, new File(["other"], "other.png", { type: "image/png" }));
    expect(input).toBeValid();
  });

  it("shows other upload errors in full", async () => {
    const { user } = await open({ "POST /v1/media": () => fail(503, "SERVICE_UNAVAILABLE") }, BOTH);
    await user.upload(screen.getByLabelText("File (optional)"), photo());
    await user.click(screen.getByRole("button", { name: "Send" }));
    const alert = await screen.findByRole("alert");
    expect(within(alert).getByText("The file was not uploaded")).toBeInTheDocument();
    expect(alert).toHaveTextContent("SERVICE_UNAVAILABLE");
  });

  it("offers no file when the provider cannot send media", async () => {
    await open({}, ["send_text"]);
    expect(screen.queryByLabelText("File (optional)")).toBeNull();
  });
});
