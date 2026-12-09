import type { Metadata } from "next";
import { Lab } from "@/components/Lab";
import { config } from "@/lib/config";

export const dynamic = "force-dynamic";

export const metadata: Metadata = { title: "AuthScope lab" };

export default function Page() {
  return <Lab rpId={config.rpId} origin={config.publicUrl} phishingOrigin={config.phishingOrigin} mailUrl={config.mailUrl} />;
}
