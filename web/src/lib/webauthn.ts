/**
 * Passkey ceremonies. The server sends and expects binary fields as base64url.
 * Converted here because not every supported browser has
 * `parseCreationOptionsFromJSON` and `toJSON`.
 */

/** The person closed the prompt, it timed out, or no matching passkey exists. */
export class PasskeyCancelledError extends Error {
  override readonly name = "PasskeyCancelledError";
}

/** This device already holds a passkey for the account. */
export class PasskeyExistsError extends Error {
  override readonly name = "PasskeyExistsError";
}

interface DescriptorJson {
  id: string;
  type: "public-key";
  transports?: AuthenticatorTransport[];
}

export interface CreationOptions {
  publicKey: Omit<
    PublicKeyCredentialCreationOptions,
    "challenge" | "user" | "excludeCredentials"
  > & {
    challenge: string;
    user: { id: string; name: string; displayName: string };
    excludeCredentials?: DescriptorJson[] | null;
  };
}

export interface RequestOptions {
  publicKey: Omit<PublicKeyCredentialRequestOptions, "challenge" | "allowCredentials"> & {
    challenge: string;
    allowCredentials?: DescriptorJson[] | null;
  };
}

export function fromBase64Url(text: string): Uint8Array<ArrayBuffer> {
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

export function toBase64Url(data: ArrayBuffer): string {
  let binary = "";
  for (const byte of new Uint8Array(data)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const descriptors = (list: DescriptorJson[] | null | undefined) =>
  (list ?? []).map((item) => ({ ...item, id: fromBase64Url(item.id) }));

export function passkeysSupported(): boolean {
  return typeof window.PublicKeyCredential === "function" && "credentials" in navigator;
}

async function prompt(run: () => Promise<Credential | null>): Promise<PublicKeyCredential> {
  try {
    const credential = await run();
    if (credential) return credential as PublicKeyCredential;
  } catch (error) {
    const name = error instanceof DOMException ? error.name : null;
    if (name === "InvalidStateError") throw new PasskeyExistsError();
    if (name !== "NotAllowedError" && name !== "AbortError") throw error;
  }
  throw new PasskeyCancelledError();
}

export async function createPasskey({ publicKey }: CreationOptions): Promise<unknown> {
  const credential = await prompt(() =>
    navigator.credentials.create({
      publicKey: {
        ...publicKey,
        challenge: fromBase64Url(publicKey.challenge),
        user: { ...publicKey.user, id: fromBase64Url(publicKey.user.id) },
        excludeCredentials: descriptors(publicKey.excludeCredentials),
      },
    }),
  );
  const response = credential.response as AuthenticatorAttestationResponse;
  return {
    id: credential.id,
    rawId: toBase64Url(credential.rawId),
    type: credential.type,
    response: {
      attestationObject: toBase64Url(response.attestationObject),
      clientDataJSON: toBase64Url(response.clientDataJSON),
      transports: response.getTransports?.() ?? [],
    },
    clientExtensionResults: {},
  };
}

export async function getPasskey({ publicKey }: RequestOptions): Promise<unknown> {
  const credential = await prompt(() =>
    navigator.credentials.get({
      publicKey: {
        ...publicKey,
        challenge: fromBase64Url(publicKey.challenge),
        allowCredentials: descriptors(publicKey.allowCredentials),
      },
    }),
  );
  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    id: credential.id,
    rawId: toBase64Url(credential.rawId),
    type: credential.type,
    response: {
      authenticatorData: toBase64Url(response.authenticatorData),
      clientDataJSON: toBase64Url(response.clientDataJSON),
      signature: toBase64Url(response.signature),
      userHandle: response.userHandle ? toBase64Url(response.userHandle) : null,
    },
    clientExtensionResults: {},
  };
}
