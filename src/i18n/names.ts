import type { useTranslations } from "next-intl";

/**
 * Name given to the administrator created at first start. While the account keeps it, the
 * interface shows it in the reader's language ("Administrator" / "Administrateur").
 */
export const BOOTSTRAP_ADMIN_NAME = "Administrator";

type NamesTranslator = ReturnType<typeof useTranslations<"names">>;

/** A user's name as displayed (the bootstrap administrator's default name is translated). */
export function userDisplayName(t: NamesTranslator, name: string): string {
  return name === BOOTSTRAP_ADMIN_NAME ? t("bootstrapAdmin") : name;
}

/** A team's name as displayed: a personal team stores its owner's name and reads "X's space". */
export function teamDisplayName(t: NamesTranslator, team: { name: string; isPersonal: boolean }): string {
  return team.isPersonal ? t("personalTeam", { name: userDisplayName(t, team.name) }) : team.name;
}
