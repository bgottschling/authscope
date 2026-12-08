import { checkDatabase } from "@/lib/db";

export const dynamic = "force-dynamic";

/**
 * Readiness: the database answers and the schema is current. Kubernetes stops
 * sending traffic while this fails. Liveness (/api/health) doesn't touch the
 * database, so a database outage doesn't make the kubelet restart the lab.
 */
export async function GET() {
  try {
    await checkDatabase();
    return Response.json({ status: "ready" }, { headers: { "Cache-Control": "no-store" } });
  } catch (e) {
    return Response.json({ status: "not ready", reason: (e as Error).message }, { status: 503, headers: { "Cache-Control": "no-store" } });
  }
}
