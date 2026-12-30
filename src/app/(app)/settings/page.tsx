import { redirect } from "next/navigation";

/** Settings index: notifications is the only settings page for now. */
export default function SettingsPage() {
  redirect("/settings/notifications");
}
