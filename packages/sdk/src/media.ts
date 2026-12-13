import { buildMediaUrl } from "./delivery.js";
import type {
  MediaAssetRef,
  OvertAudioValue,
  OvertEntry,
  OvertFileValue,
  OvertFocalPoint,
  OvertImageValue,
  OvertRef,
  OvertVideoValue,
} from "./types.js";

export function mediaUrl(baseUrl: string, assetOrId: MediaAssetRef): string {
  return buildMediaUrl(baseUrl, assetOrId);
}

function clamp01(n: number): number {
  if (!Number.isFinite(n)) {
    return 0.5;
  }
  if (n < 0) return 0;
  if (n > 1) return 1;
  return n;
}

/**
 * Converts a normalized [0, 1] OvertCMS focal point into a CSS `object-position` value (e.g. `"25% 75%"`).
 */
export function getFocalPointPosition(focalPoint?: OvertFocalPoint | null): string {
  if (!focalPoint) {
    return "50% 50%";
  }
  const xPct = Math.round(clamp01(focalPoint.x) * 10000) / 100;
  const yPct = Math.round(clamp01(focalPoint.y) * 10000) / 100;
  return `${xPct}% ${yPct}%`;
}

export interface ImageProps {
  src: string;
  alt: string;
  title?: string;
  style?: { objectPosition: string; [key: string]: string | number | undefined };
  loading?: "lazy" | "eager";
  decoding?: "async" | "auto" | "sync";
  width?: number;
  height?: number;
  className?: string;
  [key: string]: unknown;
}

export function getImageProps(
  baseUrl: string,
  image: OvertImageValue,
  overrides?: Partial<ImageProps>,
): ImageProps {
  const objectPosition = image.focalPoint ? getFocalPointPosition(image.focalPoint) : undefined;
  const baseStyle = objectPosition ? { objectPosition } : undefined;
  const mergedStyle =
    baseStyle || overrides?.style
      ? {
          ...(baseStyle ?? {}),
          ...(overrides?.style ?? {}),
        }
      : undefined;

  const props: ImageProps = {
    src: mediaUrl(baseUrl, image.assetId),
    alt: image.alt ?? "",
    ...(image.title ? { title: image.title } : {}),
    ...(mergedStyle ? { style: mergedStyle as ImageProps["style"] } : {}),
    ...overrides,
  };
  if (mergedStyle) {
    props.style = mergedStyle as ImageProps["style"];
  }
  return props;
}

export interface VideoProps {
  src: string;
  poster?: string;
  title?: string;
  controls?: boolean;
  preload?: "none" | "metadata" | "auto";
  className?: string;
  [key: string]: unknown;
}

export function getVideoProps(
  baseUrl: string,
  video: OvertVideoValue,
  overrides?: Partial<VideoProps>,
): VideoProps {
  return {
    src: mediaUrl(baseUrl, video.assetId),
    ...(video.posterAssetId ? { poster: mediaUrl(baseUrl, video.posterAssetId) } : {}),
    ...(video.title ? { title: video.title } : {}),
    ...overrides,
  };
}

export interface AudioProps {
  src: string;
  title?: string;
  controls?: boolean;
  preload?: "none" | "metadata" | "auto";
  className?: string;
  [key: string]: unknown;
}

export function getAudioProps(
  baseUrl: string,
  audio: OvertAudioValue,
  overrides?: Partial<AudioProps>,
): AudioProps {
  return {
    src: mediaUrl(baseUrl, audio.assetId),
    ...(audio.title ? { title: audio.title } : {}),
    ...overrides,
  };
}

export interface FileProps {
  href: string;
  title?: string;
  "aria-label"?: string;
}

export function getFileProps(baseUrl: string, file: OvertFileValue): FileProps {
  return {
    href: mediaUrl(baseUrl, file.assetId),
    ...(file.title ? { title: file.title } : {}),
    ...(file.alt ? { "aria-label": file.alt } : {}),
  };
}

export function isOvertImageValue(value: unknown): value is OvertImageValue {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof (value as OvertImageValue).assetId === "string" &&
    (value as OvertImageValue).assetId.length > 0
  );
}

export function isOvertAudioValue(value: unknown): value is OvertAudioValue {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof (value as OvertAudioValue).assetId === "string" &&
    (value as OvertAudioValue).assetId.length > 0
  );
}

export function isOvertVideoValue(value: unknown): value is OvertVideoValue {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof (value as OvertVideoValue).assetId === "string" &&
    (value as OvertVideoValue).assetId.length > 0
  );
}

export function isOvertFileValue(value: unknown): value is OvertFileValue {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof (value as OvertFileValue).assetId === "string" &&
    (value as OvertFileValue).assetId.length > 0
  );
}

/**
 * Type guard checking whether an `OvertRef<T>` value has been expanded inline via `?expand=`.
 */
export function isExpandedRef<T extends OvertEntry<Record<string, unknown>> = OvertEntry>(
  ref: OvertRef<T> | undefined,
): ref is T {
  return (
    typeof ref === "object" &&
    ref !== null &&
    typeof (ref as OvertEntry).id === "string" &&
    typeof (ref as OvertEntry).postType === "string" &&
    typeof (ref as OvertEntry).data === "object" &&
    (ref as OvertEntry).data !== null
  );
}
