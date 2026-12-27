import type { Locale } from "@/i18n/locales";
import { teamDisplayName, userDisplayName } from "@/i18n/names";
import { getStaticNamesTranslator, getStaticTranslator } from "@/i18n/translator";
import { isTeamRole } from "@/lib/auth/roles";
import type { NotificationKind } from "@/lib/db/schema/app";
import { SEVERITIES } from "@/lib/queries/labels";

/** Rendered e-mail (plain text + HTML alternative). */
export interface RenderedEmail {
  subject: string;
  text: string;
  html: string;
}

/** One line of a notification e-mail. */
export interface NotificationEmailItem {
  kind: NotificationKind;
  vulnId: string;
  vulnTitle: string | null;
  severity: string;
  priority: number;
  projectName: string | null;
  componentLabel: string | null;
}

const HTML_ESCAPES: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

/** Escapes a dynamic value for HTML text and attribute contexts. */
export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (c) => HTML_ESCAPES[c] ?? c);
}

/** Single-line value for subjects / plain text (no CR/LF, bounded length). */
const oneLine = (value: string, max = 160) => {
  const flat = value.replace(/[\r\n\t]+/g, " ").trim();
  return flat.length > max ? `${flat.slice(0, max - 1)}…` : flat;
};

/** Absolute link inside the app. */
export function appUrl(baseUrl: string, path: string): string {
  return new URL(path, baseUrl).toString();
}

export const vulnPath = (vulnId: string) => `/vulns/${encodeURIComponent(vulnId)}`;
export const INBOX_PATH = "/inbox";

type Translator = ReturnType<typeof getStaticTranslator>;

const severityLabel = (t: Translator, severity: string) =>
  (SEVERITIES as readonly string[]).includes(severity)
    ? t(`labels.severity.${severity as (typeof SEVERITIES)[number]}`)
    : severity;

/** Shared HTML shell of every e-mail. */
export function emailLayout(locale: Locale, title: string, bodyHtml: string, footerHtml: string): string {
  return `<!DOCTYPE html>
<html lang="${locale}">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${escapeHtml(title)}</title></head>
<body style="margin:0;padding:24px;background:#f6f6f4;font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#1c1917;font-size:14px;line-height:1.5">
<div style="max-width:640px;margin:0 auto;background:#ffffff;border:1px solid #e7e5e4;border-radius:8px;padding:24px">
<p style="margin:0 0 16px;font-weight:600;color:#92400e">tocsin</p>
${bodyHtml}
<hr style="border:none;border-top:1px solid #e7e5e4;margin:24px 0 12px">
<p style="margin:0;color:#78716c;font-size:12px">${footerHtml}</p>
</div>
</body>
</html>`;
}

function itemLines(t: Translator, item: NotificationEmailItem, baseUrl: string) {
  const url = appUrl(baseUrl, vulnPath(item.vulnId));
  const where = [item.projectName, item.componentLabel].filter((v): v is string => Boolean(v)).join(" — ");
  const title = item.vulnTitle ? oneLine(item.vulnTitle) : null;
  const kind = t(`labels.notificationKind.${item.kind}`);
  const meta = t("emails.notifications.meta", { priority: item.priority, severity: severityLabel(t, item.severity) });
  const text = [
    `- [${kind}] ${item.vulnId}${title ? ` — ${title}` : ""}`,
    `  ${meta}${where ? ` · ${oneLine(where)}` : ""}`,
    `  ${url}`,
  ].join("\n");
  const html = `<li style="margin:0 0 12px">
<span style="font-size:12px;color:#57534e">${escapeHtml(kind)}</span><br>
<a href="${escapeHtml(url)}" style="color:#9a3412;font-weight:600;text-decoration:none">${escapeHtml(item.vulnId)}</a>${title ? ` — ${escapeHtml(title)}` : ""}<br>
<span style="font-size:12px;color:#57534e">${escapeHtml(meta)}${where ? ` · ${escapeHtml(oneLine(where))}` : ""}</span>
</li>`;
  return { text, html };
}

/**
 * E-mail listing notifications (immediate alert or daily digest). Every dynamic value is escaped.
 * @param items Notifications to list (at least one).
 */
export function renderNotificationsEmail(
  items: readonly NotificationEmailItem[],
  options: { baseUrl: string; mode: "immediate" | "daily"; locale: Locale },
): RenderedEmail {
  const t = getStaticTranslator(options.locale);
  const count = items.length;
  const first = items[0];
  const subject =
    options.mode === "daily"
      ? t("emails.notifications.dailySubject", { count })
      : count === 1 && first
        ? first.componentLabel
          ? t("emails.notifications.oneSubjectWithComponent", {
              kind: t(`labels.notificationKind.${first.kind}`),
              id: first.vulnId,
              component: oneLine(first.componentLabel, 60),
            })
          : t("emails.notifications.oneSubject", { kind: t(`labels.notificationKind.${first.kind}`), id: first.vulnId })
        : t("emails.notifications.manySubject", { count });
  const intro =
    options.mode === "daily"
      ? t("emails.notifications.dailyIntro")
      : t("emails.notifications.immediateIntro", { count });
  const inbox = appUrl(options.baseUrl, INBOX_PATH);
  const lines = items.map((item) => itemLines(t, item, options.baseUrl));
  const footer = t("emails.notifications.footer");

  const text = [
    intro,
    "",
    ...lines.map((l) => l.text),
    "",
    t("emails.notifications.inboxText", { url: inbox }),
    "",
    "--",
    footer,
  ].join("\n");
  const body = `<p style="margin:0 0 16px">${escapeHtml(intro)}</p>
<ul style="margin:0 0 16px;padding-left:20px">${lines.map((l) => l.html).join("\n")}</ul>
<p style="margin:0"><a href="${escapeHtml(inbox)}" style="color:#9a3412">${escapeHtml(t("emails.notifications.openInbox"))}</a></p>`;
  return { subject: oneLine(subject, 200), text, html: emailLayout(options.locale, subject, body, escapeHtml(footer)) };
}

/**
 * Invitation to create a local account. The link carries the clear token: never log the result.
 */
export function renderInvitationEmail(input: {
  link: string;
  expiresAt: Date;
  team?: { name: string; isPersonal: boolean } | null;
  role?: string | null;
  inviterName?: string | null;
  locale: Locale;
}): RenderedEmail {
  const t = getStaticTranslator(input.locale);
  const tn = getStaticNamesTranslator(input.locale);
  const expires = new Intl.DateTimeFormat(input.locale, {
    dateStyle: "long",
    timeStyle: "short",
    timeZone: "UTC",
  }).format(input.expiresAt);
  const team = input.team ? oneLine(teamDisplayName(tn, input.team), 80) : null;
  const role = isTeamRole(input.role) ? t(`labels.teamRole.${input.role}`).toLowerCase() : (input.role ?? null);
  const inviter = input.inviterName ? oneLine(userDisplayName(tn, input.inviterName), 80) : null;
  const who = inviter ? t("emails.invitation.invitedBy", { inviter }) : t("emails.invitation.invited");
  const where = team
    ? role
      ? t("emails.invitation.teamWithRole", { team, role })
      : t("emails.invitation.team", { team })
    : "";
  const intro = t("emails.invitation.intro", { who, where });
  const subject = t("emails.invitation.subject");
  const validity = t("emails.invitation.validity", { date: expires });
  const ignore = t("emails.invitation.ignore");

  const text = [intro, "", t("emails.invitation.openLink"), input.link, "", validity, ignore].join("\n");
  const body = `<p style="margin:0 0 16px">${escapeHtml(intro)}</p>
<p style="margin:0 0 16px"><a href="${escapeHtml(input.link)}" style="display:inline-block;background:#9a3412;color:#ffffff;padding:10px 16px;border-radius:6px;text-decoration:none;font-weight:600">${escapeHtml(t("emails.invitation.button"))}</a></p>
<p style="margin:0 0 8px;font-size:12px;color:#57534e;word-break:break-all">${escapeHtml(input.link)}</p>
<p style="margin:0">${escapeHtml(validity)}</p>`;
  return { subject, text, html: emailLayout(input.locale, subject, body, escapeHtml(ignore)) };
}
