import { LocaleSwitcher } from "@/components/app-shell/locale-switcher";
import { TocsinLogo } from "@/components/brand/tocsin-logo";

/** Centered layout for unauthenticated pages (login, invitation). */
export default function AuthLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <main className="relative flex min-h-dvh flex-col items-center justify-center gap-6 bg-muted/40 p-4">
      <LocaleSwitcher className="absolute top-3 right-3" />
      <div className="flex flex-col items-center gap-3 text-xl font-semibold">
        <TocsinLogo className="size-16" />
        tocsin
      </div>
      <div className="w-full max-w-sm">{children}</div>
    </main>
  );
}
