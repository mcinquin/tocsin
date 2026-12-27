import { useId } from "react";
import { cn } from "@/lib/utils";

interface BrandIconProps {
  className?: string;
  /** Accessible label; omit when the icon sits next to the visible "tocsin" wordmark. */
  title?: string;
}

/** Bronze gradients shared by the logo and the mark (ids are made unique per instance). */
function BronzeDefs({ id }: { id: string }) {
  return (
    <defs>
      <linearGradient id={`${id}-t`} x1="0" y1="0" x2="1" y2="1">
        <stop offset="0" stopColor="#f6d39a" />
        <stop offset="1" stopColor="#d99a52" />
      </linearGradient>
      <linearGradient id={`${id}-r`} x1="0" y1="0" x2="0" y2="1">
        <stop offset="0" stopColor="#c8863e" />
        <stop offset=".45" stopColor="#e3a866" />
        <stop offset="1" stopColor="#9a5f27" />
      </linearGradient>
      <linearGradient id={`${id}-l`} x1="0" y1="0" x2="0" y2="1">
        <stop offset="0" stopColor="#8a5424" />
        <stop offset="1" stopColor="#5a3414" />
      </linearGradient>
    </defs>
  );
}

/** Cracked bronze cube (a vulnerable component), drawn in a 64×32 box at the origin. */
function BronzeCube({ id }: { id: string }) {
  return (
    <>
      <path d="M32 0 18 8v16l14 8 14-8V8z" fill={`url(#${id}-r)`} />
      <path d="M32 0 46 8 32 16 18 8z" fill={`url(#${id}-t)`} />
      <path d="M32 16v16l-14-8V8z" fill={`url(#${id}-l)`} />
      <path d="M32 16v16" stroke="#f6d39a" strokeOpacity=".5" strokeWidth=".8" />
    </>
  );
}

function a11y(title?: string) {
  return title ? { role: "img" as const, "aria-label": title } : { "aria-hidden": true as const };
}

/**
 * Full logo: the cracked component hanging in a belfry arch, ringing the tocsin.
 * Use at ≥ 32 px (header, login page).
 */
export function TocsinLogo({ className, title }: BrandIconProps) {
  const id = useId().replace(/:/g, "");
  return (
    <svg viewBox="0 0 64 64" className={cn("size-8 shrink-0", className)} {...a11y(title)}>
      <BronzeDefs id={id} />
      <rect width="64" height="64" rx="14" fill="#18181b" />
      <path d="M32 5 50 19H14z" fill="#a1a1aa" />
      <path d="M15 21h34v38h-6V35a11 11 0 0 0-22 0v24h-6z" fill="#a1a1aa" />
      <g transform="translate(14.4 30) scale(.55)">
        <BronzeCube id={id} />
      </g>
      <path
        d="M33 30.5 31.6 35l2 2.2-1.8 3"
        fill="none"
        stroke="#18181b"
        strokeWidth="1.6"
        strokeLinejoin="round"
        strokeLinecap="round"
      />
      <circle cx="32" cy="52" r="2.8" fill="#d9a05b" />
    </svg>
  );
}
