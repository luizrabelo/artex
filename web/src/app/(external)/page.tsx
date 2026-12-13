import { t as tt } from "@/i18n";
import { redirect } from "next/navigation";

export default function Home() {
  redirect("/function/tasks");
  return <>{tt("Coming Soon")}</>;
}
