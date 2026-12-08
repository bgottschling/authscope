// The OIDC and SAML flows run in a pop-up so the lab page keeps drawing. This
// page tells the opener the flow ended, then closes.

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

export function popupPage(title: string, message: string, ok: boolean, runId?: string, extraHeaders?: Headers, kind: "oidc" | "saml" = "oidc"): Response {
  const body = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>${esc(title)}</title>
<style>body{font:15px/1.5 system-ui,sans-serif;margin:2rem;color:#1f2328}h1{font-size:1.1rem}</style></head>
<body><h1>${esc(title)}</h1><p>${esc(message)}</p><p>You can close this window.</p>
<script>
  try { window.opener && window.opener.postMessage(${JSON.stringify({ type: `authscope:${kind}-done`, ok, runId: runId ?? null })}, location.origin); } catch (e) {}
  setTimeout(function () { window.close(); }, ${ok ? 600 : 4000});
</script></body></html>`;
  const headers = new Headers(extraHeaders);
  headers.set("Content-Type", "text/html; charset=utf-8");
  headers.set("Cache-Control", "no-store");
  headers.set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'");
  return new Response(body, { status: ok ? 200 : 400, headers });
}
