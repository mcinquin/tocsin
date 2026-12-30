import type { Metadata } from "next";
import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { ArrowLeftIcon } from "lucide-react";
import { getTranslations } from "next-intl/server";
import { decodeVulnParam, loadVulnerabilityView, resolveVulnParam } from "@/components/vulns/detail/data";
import {
  VulnDescription,
  VulnHeader,
  VulnKeyFacts,
  VulnMatches,
  VulnTechnicalDetails,
} from "@/components/vulns/detail/sections";
import { requireSession } from "@/lib/auth/guards";

export async function generateMetadata({ params }: { params: Promise<{ id: string }> }): Promise<Metadata> {
  const { id } = await params;
  return { title: decodeVulnParam(id).slice(0, 80) };
}

/**
 * Full vulnerability page (typed URL, reload or "open full page"): the essentials first, then
 * every technical detail. Aliases (GHSA-…, distro ids) redirect to the canonical id.
 */
export default async function VulnerabilityPage({ params }: { params: Promise<{ id: string }> }) {
  const session = await requireSession();
  const t = await getTranslations("vuln");
  const { requested, canonical } = await resolveVulnParam((await params).id);
  if (!canonical) notFound();
  if (canonical !== requested) redirect(`/vulns/${encodeURIComponent(canonical)}`);
  const view = await loadVulnerabilityView(session.user.id, canonical);
  if (!view) notFound();

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-3">
        <Link
          href="/explorer"
          className="inline-flex w-fit items-center gap-1 text-sm text-muted-foreground hover:text-foreground"
        >
          <ArrowLeftIcon className="size-4" aria-hidden="true" /> {t("back")}
        </Link>
        <VulnHeader view={view} showId />
      </div>
      <VulnKeyFacts view={view} />
      <VulnDescription view={view} />
      <VulnMatches view={view} />
      <VulnTechnicalDetails view={view} />
    </div>
  );
}
