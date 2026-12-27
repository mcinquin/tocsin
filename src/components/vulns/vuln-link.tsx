import Link from "next/link";
import { cn } from "@/lib/utils";

/**
 * Link to a vulnerability, stretched over its nearest positioned ancestor (`relative` row or
 * card) so the whole item is clickable while the id stays the link's accessible name.
 * Controls inside that item need `relative z-10` to stay above the link. From a list, the
 * link opens the side panel (intercepted route); typed or reloaded, the URL shows the full page.
 */
export function VulnLink({ id, className }: { id: string; className?: string }) {
  return (
    <Link
      href={`/vulns/${encodeURIComponent(id)}`}
      className={cn("font-mono font-medium after:absolute after:inset-0 hover:underline", className)}
    >
      {id}
    </Link>
  );
}
