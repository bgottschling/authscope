import type { NextRequest } from "next/server";
import { config } from "@/lib/config";
import { esc, page } from "@/lib/html";
import { FlowError } from "@/lib/passkey";
import { mockIdpRequest, mockIdpRespond } from "@/lib/saml";

export const dynamic = "force-dynamic";

/** The mock IdP's sign-in page: no password (it's a mock), just the name to sign in as. */
export async function GET(req: NextRequest) {
  const samlRequest = req.nextUrl.searchParams.get("SAMLRequest");
  const relayState = req.nextUrl.searchParams.get("RelayState");
  try {
    await mockIdpRequest(samlRequest, relayState);
  } catch (e) {
    return page("Lab IdP", `<h1>Lab IdP (mock)</h1><p>${esc(e instanceof FlowError ? e.message : "That request didn't work.")}</p>`, 400);
  }
  return page(
    "Lab IdP",
    `<h1>Lab IdP (mock)</h1>
<p class="hint">A stand-in identity provider: it asks for no password and signs whatever name you give. ${samlRequest ? "It's answering the lab's request." : "No request came with you: this is IdP-initiated."}</p>
<form method="post" action="/api/saml/mock-idp/sso">
  <input type="hidden" name="SAMLRequest" value="${esc(samlRequest ?? "")}">
  <input type="hidden" name="RelayState" value="${esc(relayState ?? "")}">
  <p><label>Sign in as <input name="nameId" value="alice" pattern="[A-Za-z0-9._@-]{1,64}" required></label></p>
  <button type="submit">Continue</button>
</form>`,
  );
}

/** Signs the assertion and posts it to the SP, as an IdP's page does: a form the script submits. */
export async function POST(req: NextRequest) {
  const form = await req.formData().catch(() => undefined);
  const get = (k: string) => {
    const v = form?.get(k);
    return typeof v === "string" && v ? v : null;
  };
  try {
    const { xml, relayState } = await mockIdpRespond(get("SAMLRequest"), get("RelayState"), get("nameId"));
    const body = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Lab IdP</title></head>
<body><form id="f" method="post" action="${esc(config.saml.acsUrl)}">
<input type="hidden" name="SAMLResponse" value="${esc(Buffer.from(xml).toString("base64"))}">
<input type="hidden" name="RelayState" value="${esc(relayState)}">
<noscript><button type="submit">Continue to the lab</button></noscript></form>
<script>document.getElementById("f").submit();</script></body></html>`;
    return new Response(body, { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Referrer-Policy": "same-origin" } });
  } catch (e) {
    return page("Lab IdP", `<h1>Lab IdP (mock)</h1><p>${esc(e instanceof FlowError ? e.message : (e as Error).message)}</p>`, 400);
  }
}
