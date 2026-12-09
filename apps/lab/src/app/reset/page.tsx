"use client";

import { useEffect, useState } from "react";

/**
 * Where a reset email's link lands. The token is read once from the URL and
 * then removed from it (and from history), so it doesn't linger in the
 * address bar; the lab's Referrer-Policy (same-origin) keeps it out of other
 * sites' logs.
 */
export default function ResetPage() {
  const [token, setToken] = useState<string>();
  const [password, setPassword] = useState("");
  const [state, setState] = useState<{ tone: "ok" | "error"; text: string }>();
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    // Read once, then drop it from the URL. A second run (React's dev mode
    // runs effects twice) finds the URL clean and keeps the token it has.
    const t = new URLSearchParams(window.location.search).get("token");
    if (t) {
      setToken(t);
      window.history.replaceState(null, "", "/reset");
    } else {
      setToken((prev) => prev ?? "");
    }
  }, []);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setState(undefined);
    try {
      const r = await fetch("/api/password/reset/complete", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token, password }),
      });
      const body = (await r.json().catch(() => ({}))) as { error?: string; username?: string; sessionsEnded?: number; sessionsLeft?: number };
      if (!r.ok) throw new Error(body.error ?? `${r.status}`);
      setState({
        tone: "ok",
        text: `Password changed for ${body.username}. ${body.sessionsLeft ? `${body.sessionsLeft} other sessions are still signed in. ` : body.sessionsEnded ? `${body.sessionsEnded} other sessions were signed out. ` : ""}Go back to the lab and sign in with the new one.`,
      });
      setPassword("");
    } catch (err) {
      setState({ tone: "error", text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="reset-page">
      <form className="flow" onSubmit={submit}>
        <h2>Choose a new password</h2>
        <p className="hint">Never a real one: this is the lab. 15 characters or more.</p>
        <label>
          New password
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" maxLength={256} />
        </label>
        <button type="submit" disabled={busy || !token || !password}>
          {busy ? "Working…" : "Set the password"}
        </button>
        {token === "" && <p className="note error">This page needs the link from the reset email.</p>}
        {state && (
          <p className={`note ${state.tone}`} role="status">
            {state.text}
          </p>
        )}
        <a href="/lab">Back to the lab</a>
      </form>
    </div>
  );
}
