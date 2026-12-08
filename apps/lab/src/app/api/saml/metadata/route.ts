import { spMetadata } from "@/lib/saml";

export const dynamic = "force-dynamic";

/** The SP's metadata: its entity ID (this URL) and where to post responses. */
export function GET() {
  return new Response(spMetadata(), { headers: { "Content-Type": "application/samlmetadata+xml", "Cache-Control": "no-store" } });
}
