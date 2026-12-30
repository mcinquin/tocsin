import { redirect } from "next/navigation";

/** `/vulns` has no listing of its own: the explorer is the catalogue view. */
export default function VulnsIndexPage() {
  redirect("/explorer");
}
