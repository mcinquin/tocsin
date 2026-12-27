import Link from "next/link";
import { cn } from "@/lib/utils";

/**
 * Segmented control made of links (state lives in the URL, works without JavaScript).
 * Visually matches the admin sub-navigation.
 */
export function LinkTabs({
  items,
  label,
  className,
  scroll = true,
}: {
  items: { href: string; label: string; isActive: boolean }[];
  label: string;
  className?: string;
  /** False keeps the scroll position (tabs in the middle of a page). */
  scroll?: boolean;
}) {
  return (
    <nav
      aria-label={label}
      className={cn("flex w-fit max-w-full gap-1 overflow-x-auto rounded-lg bg-muted p-1", className)}
    >
      {items.map((item) => (
        <Link
          key={item.href}
          href={item.href}
          scroll={scroll}
          aria-current={item.isActive ? "page" : undefined}
          className={cn(
            "rounded-md px-3 py-1 text-sm font-medium whitespace-nowrap text-muted-foreground hover:text-foreground",
            item.isActive && "bg-background text-foreground shadow-sm",
          )}
        >
          {item.label}
        </Link>
      ))}
    </nav>
  );
}
