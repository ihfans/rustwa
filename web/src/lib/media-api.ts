import type { TFunction } from "i18next";
import { ApiError, apiRequest } from "./api";

export interface Media {
  id: string;
  kind: "image" | "video" | "audio" | "document" | "sticker";
  mime_type: string;
  size_bytes: number;
  width: number | null;
  height: number | null;
  file_name: string | null;
  available: boolean;
  created_at: string;
}

export const MAX_MEDIA_BYTES = 16 * 1_024 * 1_024;

const OFFICE = "application/vnd.openxmlformats-officedocument";
/** Browsers often report no type or a different one, so the file name decides first. */
const TYPES: Record<string, string> = {
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  png: "image/png",
  webp: "image/webp",
  mp4: "video/mp4",
  "3gp": "video/3gpp",
  ogg: "audio/ogg",
  oga: "audio/ogg",
  opus: "audio/ogg",
  mp3: "audio/mpeg",
  aac: "audio/aac",
  m4a: "audio/mp4",
  amr: "audio/amr",
  pdf: "application/pdf",
  docx: `${OFFICE}.wordprocessingml.document`,
  xlsx: `${OFFICE}.spreadsheetml.sheet`,
  pptx: `${OFFICE}.presentationml.presentation`,
  txt: "text/plain",
  csv: "text/csv",
};
/** For the `accept` attribute of a file input. */
export const ACCEPTED_FILES = Object.keys(TYPES)
  .map((extension) => `.${extension}`)
  .join(",");

/** The type to declare for a file, or null when the server does not take such files. */
export function mediaType(file: File): string | null {
  const extension = /\.([^.]+)$/.exec(file.name)?.[1]?.toLowerCase() ?? "";
  if (Object.hasOwn(TYPES, extension)) return TYPES[extension] ?? null;
  return Object.values(TYPES).includes(file.type) ? file.type : null;
}

/** What is wrong with a file before it is uploaded; null when nothing is. */
export function fileProblem(t: TFunction, file: File): string | null {
  if (mediaType(file) === null) return t("media.unsupportedType");
  if (file.size === 0) return t("media.empty");
  if (file.size > MAX_MEDIA_BYTES) return t("media.tooLarge");
  return null;
}

/** Why the server refused an upload; null for errors that need the full details. */
export function uploadProblem(t: TFunction, error: unknown): string | null {
  if (!(error instanceof ApiError)) return null;
  const details = (error.details ?? {}) as { reason?: unknown; file?: unknown; quota?: unknown };
  // A proxy in front of the server can refuse the size with an answer of its own.
  if (error.status === 413) return t("media.tooLargeForServer");
  if (error.code === "UNSUPPORTED_MEDIA_TYPE") {
    return details.reason === "type_mismatch"
      ? t("media.typeMismatch")
      : t("media.unsupportedType");
  }
  if (error.code === "VALIDATION_ERROR") {
    if (details.file === "malware") return t("media.malware");
    if (details.file === "too_many_pixels") return t("media.tooManyPixels");
    if (details.file === "empty") return t("media.empty");
  }
  if (error.code === "QUOTA_EXCEEDED" && details.quota === "max_media_bytes") {
    return t("media.quota");
  }
  return null;
}

export async function uploadMedia(file: File): Promise<Media> {
  const res = await apiRequest<Media>("/v1/media", {
    method: "POST",
    file,
    headers: {
      "Content-Type": mediaType(file) ?? "application/octet-stream",
      "X-RustWa-File-Name": encodeURIComponent(file.name),
    },
  });
  return res.data;
}
