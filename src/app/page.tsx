import { redirect } from "next/navigation";

/** Entry point: the dashboard (the (app) layout sends anonymous users to /login). */
export default function HomePage() {
  redirect("/dashboard");
}
