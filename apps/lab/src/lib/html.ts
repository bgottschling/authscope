// Small server-rendered pages for links opened from email: no app shell, no
// scripts. Referrer-Policy: same-origin keeps a token in the URL from leaking
// to other sites. (no-referrer would too, but then browsers send "Origin: null"
// on the page's own form POST, and the same-origin check refuses it.)

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

export function page(title: string, bodyHtml: string, status = 200): Response {
  const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="same-origin"><title>${esc(title)} · AuthScope lab</title>
<style>
  :root { color-scheme: light dark; --ink: #1d2330; --muted: #5b6474; --accent: #3b5bdb; --bg: #f6f7f9; --panel: #fff; --line: #dde1e8; }
  @media (prefers-color-scheme: dark) { :root { --ink: #e6e9ef; --muted: #9aa3b2; --accent: #7c95ff; --bg: #0f1218; --panel: #161a22; --line: #2a303b; } }
  body { margin: 0; font: 15px/1.5 system-ui, sans-serif; background: var(--bg); color: var(--ink); }
  main { max-width: 440px; margin: 12vh auto; padding: 24px; background: var(--panel); border: 1px solid var(--line); border-radius: 12px; }
  h1 { font-size: 20px; margin: 0 0 8px; } p { margin: 8px 0; } .hint { color: var(--muted); font-size: 13px; }
  button, a.button { font: inherit; padding: 8px 16px; border-radius: 8px; border: 1px solid var(--accent); background: var(--accent); color: #fff; cursor: pointer; text-decoration: none; display: inline-block; }
</style></head>
<body><main>${bodyHtml}</main></body></html>`;
  return new Response(html, {
    status,
    headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Referrer-Policy": "same-origin" },
  });
}

export { esc };
