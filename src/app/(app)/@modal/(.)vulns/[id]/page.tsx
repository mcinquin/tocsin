import { getTranslations } from "next-intl/server";
import { loadVulnerabilityView, resolveVulnParam } from "@/components/vulns/detail/data";
import { VulnDescription, VulnHeader, VulnKeyFacts, VulnMatches } from "@/components/vulns/detail/sections";
import { VulnSheet } from "@/components/vulns/detail/vuln-sheet";
import { requireSession } from "@/lib/auth/guards";

/**
 * A vulnerability opened from a list: the essentials and the triage in a side panel.
 * Typing or reloading the URL renders the full page (`/vulns/[id]`) instead.
 */
export default async function VulnerabilitySheetPage({ params }: { params: Promise<{ id: string }> }) {
  const session = await requireSession();
  const { requested, canonical } = await resolveVulnParam((await params).id);
  const view = canonical ? await loadVulnerabilityView(session.user.id, canonical) : null;
  if (!view) {
    const t = await getTranslations("vuln.notFound");
    return (
      <VulnSheet id={requested} title={t("title")}>
        <p className="font-medium">{t("title")}</p>
        <p className="text-sm text-muted-foreground">{t("description")}</p>
      </VulnSheet>
    );
  }
  return (
    <VulnSheet id={view.vuln.id} title={view.vuln.title}>
      <VulnHeader view={view} showId={false} />
      <VulnKeyFacts view={view} />
      <VulnDescription view={view} />
      <VulnMatches view={view} />
    </VulnSheet>
  );
}
