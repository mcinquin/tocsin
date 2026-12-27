import { AppShell } from "@/components/app-shell/app-shell";
import { isAdminSession, requireSession } from "@/lib/auth/guards";
import { getUnreadCount } from "@/lib/queries/inbox";

/**
 * Authenticated area: every page below requires a session (pages still check their own permissions).
 * `modal` is the vulnerability side panel opened from a list (see `@modal`).
 */
export default async function AppLayout({
  children,
  modal,
}: Readonly<{ children: React.ReactNode; modal: React.ReactNode }>) {
  const session = await requireSession();
  const unreadCount = await getUnreadCount(session.user.id);
  return (
    <AppShell
      user={{ name: session.user.name, email: session.user.email }}
      isAdmin={isAdminSession(session)}
      unreadCount={unreadCount}
    >
      {children}
      {modal}
    </AppShell>
  );
}
