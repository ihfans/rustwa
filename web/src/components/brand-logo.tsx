import { cn } from "@/lib/utils";

/**
 * Product logo (decorative - the product name is always rendered next to it as text).
 * Source: /RustWa.png (1254px) → resized WebP copies in /public/brand.
 */
export function BrandLogo({ className }: { className?: string }) {
  return (
    <img
      src="/brand/logo-64.webp"
      srcSet="/brand/logo-64.webp 64w, /brand/logo-192.webp 192w"
      sizes="32px"
      width={32}
      height={32}
      alt=""
      aria-hidden="true"
      decoding="async"
      className={cn("size-8 shrink-0", className)}
    />
  );
}
