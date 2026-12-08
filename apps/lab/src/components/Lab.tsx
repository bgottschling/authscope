"use client";

import { browserSupportsWebAuthn, startAuthentication, startRegistration } from "@simplewebauthn/browser";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { Actor, FlowEvent } from "@/shared/events";
import { Inspector } from "./Inspector";
import { SequenceDiagram } from "./SequenceDiagram";

type Attack = "" | "replay" | "phishing" | "stolen-code" | "edit-token" | "unbound";

interface SessionInfo {
  signedIn: boolean;
  subject?: string;
  method?: string;
  expiresIn?: string;
  verifiedPerson?: boolean;
  lastUserVerified?: string;
}

function newRunId() {
  const b = crypto.getRandomValues(new Uint8Array(12));
  return btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function api<T>(path: string, body?: unknown, method = "POST"): Promise<T> {
  const r = await fetch(path, {
    method,
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
    credentials: "same-origin",
  });
  const data = (await r.json().catch(() => ({}))) as T & { error?: string };
  if (!r.ok) throw new Error(data.error ?? `${r.status}`);
  return data;
}

export function Lab({ rpId, origin, phishingOrigin, mailUrl }: { rpId: string; origin: string; phishingOrigin: string; mailUrl: string }) {
  const [runId, setRunId] = useState<string>("");
  const [events, setEvents] = useState<FlowEvent[]>([]);
  const [selected, setSelected] = useState<string>();
  const [username, setUsername] = useState("alice");
  const [attacks, setAttacks] = useState<Record<string, Attack>>({});
  const [busy, setBusy] = useState<string>();
  const [message, setMessage] = useState<{ tone: "ok" | "error"; text: string }>();
  const [session, setSession] = useState<SessionInfo>({ signedIn: false });
  const [supported, setSupported] = useState(true);
  const seen = useRef(new Set<string>());
  const oidcIntent = useRef<"signin" | "register">("signin");

  useEffect(() => {
    const saved = sessionStorage.getItem("authscope-run");
    setRunId(saved ?? newRunId());
    setSupported(browserSupportsWebAuthn());
  }, []);

  useEffect(() => {
    if (!runId) return;
    sessionStorage.setItem("authscope-run", runId);
    seen.current = new Set();
    setEvents([]);
    setSelected(undefined);
    const es = new EventSource(`/api/events?run=${encodeURIComponent(runId)}`);
    es.addEventListener("flow", (m) => {
      const e = JSON.parse((m as MessageEvent).data) as FlowEvent;
      if (seen.current.has(e.id)) return;
      seen.current.add(e.id);
      setEvents((prev) => [...prev, e]);
    });
    return () => es.close();
  }, [runId]);

  const local = useCallback(
    (from: Actor, to: Actor, label: string, payload?: Record<string, unknown>, status?: FlowEvent["status"]) => {
      const e: FlowEvent = { id: `local-${newRunId()}`, runId, at: Date.now(), from, to, label, kind: from === "browser" ? "request" : "response", payload, status };
      seen.current.add(e.id);
      setEvents((prev) => [...prev, e]);
    },
    [runId],
  );

  const refreshSession = useCallback(async (emitRun = false) => {
    const s = await api<SessionInfo>(`/api/session${emitRun ? `?run=${runId}` : ""}`, undefined, "GET").catch(() => ({ signedIn: false }));
    setSession(s);
  }, [runId]);

  useEffect(() => {
    if (runId) void refreshSession();
  }, [runId, refreshSession]);

  useEffect(() => {
    const onMessage = (m: MessageEvent) => {
      if (m.origin !== window.location.origin || m.data?.type !== "authscope:oidc-done") return;
      setBusy(undefined);
      const signUp = oidcIntent.current === "register";
      setMessage(
        m.data.ok
          ? { tone: "ok", text: signUp ? "Account created at Keycloak, and signed in." : "OIDC sign-in finished." }
          : { tone: "error", text: `OIDC ${signUp ? "sign-up" : "sign-in"} stopped; see the diagram.` },
      );
      void refreshSession();
    };
    window.addEventListener("message", onMessage);
    return () => window.removeEventListener("message", onMessage);
  }, [refreshSession]);

  const run = async (name: string, fn: () => Promise<string | void>) => {
    setBusy(name);
    setMessage(undefined);
    try {
      const text = await fn();
      if (text) setMessage({ tone: "ok", text });
    } catch (e) {
      const err = e as Error;
      const text = err.name === "NotAllowedError" ? "The browser or authenticator cancelled the ceremony (or it timed out)." : err.message;
      setMessage({ tone: "error", text });
    } finally {
      setBusy(undefined);
      void refreshSession();
    }
  };

  const attackOf = (flow: string) => attacks[flow] ?? "";
  const setAttack = (flow: string, a: Attack) => setAttacks((p) => ({ ...p, [flow]: a }));

  const register = () =>
    run("register", async () => {
      if (attackOf("register") === "replay") {
        await api("/api/passkey/register/verify", { runId, attack: "replay" });
        return;
      }
      const optionsJSON = await api<Parameters<typeof startRegistration>[0]["optionsJSON"]>("/api/passkey/register/options", { runId, username });
      local("browser", "authenticator", "navigator.credentials.create()", { rp: optionsJSON.rp, user: optionsJSON.user.name, challenge: optionsJSON.challenge });
      const response = await startRegistration({ optionsJSON });
      local("authenticator", "browser", "New key pair; public key + attestation", { credentialId: response.id, authenticatorAttachment: response.authenticatorAttachment, transports: response.response.transports });
      const r = await api<{ authenticator?: string }>("/api/passkey/register/verify", { runId, response });
      return `Passkey registered${r.authenticator ? ` in ${r.authenticator}` : ""}.`;
    });

  const signIn = (stepUp = false) =>
    run(stepUp ? "stepup" : "login", async () => {
      const optionsJSON = await api<Parameters<typeof startAuthentication>[0]["optionsJSON"]>("/api/passkey/login/options", { runId, stepUp });
      local("browser", "authenticator", "navigator.credentials.get()", { rpId: optionsJSON.rpId, challenge: optionsJSON.challenge, userVerification: optionsJSON.userVerification });
      const response = await startAuthentication({ optionsJSON });
      local("authenticator", "browser", "Signs challenge + origin with the private key", { credentialId: response.id, userHandle: response.response.userHandle });
      const r = await api<{ user?: string; verifiedPerson?: boolean }>("/api/passkey/login/verify", { runId, response, stepUp, attack: stepUp ? undefined : attackOf("login") || undefined });
      return stepUp ? "Step-up passed." : `Signed in as ${r.user}${r.verifiedPerson ? ", a verified person" : ""}.`;
    });

  const oidc = (intent: "signin" | "register" = "signin") => {
    setBusy(intent === "register" ? "oidc-register" : "oidc");
    setMessage(undefined);
    oidcIntent.current = intent;
    const a = intent === "signin" ? attackOf("oidc") : "";
    const query = `run=${encodeURIComponent(runId)}${a ? `&attack=${a}` : ""}${intent === "register" ? "&intent=register" : ""}`;
    const w = window.open(`/api/oidc/start?${query}`, "authscope-oidc", "popup,width=520,height=760");
    if (!w) {
      setBusy(undefined);
      setMessage({ tone: "error", text: "The pop-up was blocked. Allow pop-ups for this site." });
      return;
    }
    const timer = setInterval(() => {
      if (w.closed) {
        clearInterval(timer);
        setBusy((b) => (b === "oidc" || b === "oidc-register" ? undefined : b));
        void refreshSession();
      }
    }, 500);
  };

  const verify = () => run("verify", async () => {
    await api("/api/verifier", { runId, attack: attackOf("verify") || undefined });
    return "Claim issued. Sign in with your passkey to see the binding check.";
  });

  const sensitive = () => run("sensitive", async () => {
    await api("/api/session/sensitive", { runId });
    return "Sensitive action allowed.";
  });

  const replay = () => run("replay", async () => {
    await api("/api/session/replay", { runId });
  });

  const signOut = () => run("signout", async () => {
    await api("/api/session", {}, "DELETE");
    return "Signed out.";
  });

  const selectedIndex = useMemo(() => events.findIndex((e) => e.id === selected), [events, selected]);
  const disabled = !!busy || !runId;

  return (
    <div className="lab">
      <header className="topbar">
        <div>
          <h1>AuthScope</h1>
          <p>Real passkey and OIDC sign-ins, drawn step by step.</p>
        </div>
        <div className="session-chip" data-signed-in={session.signedIn}>
          {session.signedIn ? (
            <>
              <strong>{session.subject}</strong> · {session.method}
              {session.verifiedPerson ? " · verified person" : ""} · {session.expiresIn?.split(" ")[0]} left
            </>
          ) : (
            "Not signed in"
          )}
        </div>
      </header>

      <div className="columns">
        <nav className="flows" aria-label="Flows">
          {!supported && <p className="note error">This browser has no WebAuthn support, so the passkey flows won&apos;t run.</p>}
          <p className="note">
            RP ID <code>{rpId}</code> at <code>{origin}</code>
          </p>

          <section className="flow">
            <h2>Passkey registration</h2>
            <label>
              Username
              <input value={username} onChange={(e) => setUsername(e.target.value)} maxLength={32} autoComplete="username webauthn" />
            </label>
            <Toggle label="Replay an old registration response" checked={attackOf("register") === "replay"} onChange={(on) => setAttack("register", on ? "replay" : "")} />
            <button onClick={register} disabled={disabled}>
              {busy === "register" ? "Working…" : attackOf("register") === "replay" ? "Replay" : "Register a passkey"}
            </button>
          </section>

          <section className="flow">
            <h2>Passkey sign-in</h2>
            <Toggle label={`Phishing: relay from ${new URL(phishingOrigin).host}`} checked={attackOf("login") === "phishing"} onChange={(on) => setAttack("login", on ? "phishing" : "")} />
            <button onClick={() => signIn(false)} disabled={disabled}>
              {busy === "login" ? "Working…" : "Sign in with a passkey"}
            </button>
          </section>

          <section className="flow">
            <h2>OIDC with PKCE, through Keycloak</h2>
            <div className="radio" role="radiogroup" aria-label="OIDC attack">
              {([["", "No attack"], ["stolen-code", "Steal the code, redeem it without the verifier"], ["edit-token", "Edit a claim in the ID token"]] as const).map(([v, l]) => (
                <label key={v}>
                  <input type="radio" name="oidc-attack" checked={attackOf("oidc") === v} onChange={() => setAttack("oidc", v)} /> {l}
                </label>
              ))}
            </div>
            <div className="button-row">
              <button onClick={() => oidc("signin")} disabled={disabled}>
                {busy === "oidc" ? "Waiting for the pop-up…" : "Sign in with Keycloak"}
              </button>
              <button onClick={() => oidc("register")} disabled={disabled}>
                {busy === "oidc-register" ? "Waiting for the pop-up…" : "Create an account"}
              </button>
            </div>
            <p className="hint">
              Sign-up opens Keycloak&apos;s form (<code>prompt=create</code>) and emails a confirmation link to the{" "}
              <a href={mailUrl} target="_blank" rel="noreferrer">
                lab inbox
              </a>
              .
            </p>
          </section>

          <section className="flow">
            <h2>Verified identity (mock)</h2>
            <p className="hint">Binds a signed &quot;IAL2&quot; claim to the passkey you signed in with. Nothing real is checked.</p>
            <Toggle label="Bind the claim to a different key" checked={attackOf("verify") === "unbound"} onChange={(on) => setAttack("verify", on ? "unbound" : "")} />
            <button onClick={verify} disabled={disabled || session.method !== "passkey"}>
              Verify me
            </button>
          </section>

          <section className="flow">
            <h2>Session after sign-in</h2>
            <div className="button-row">
              <button onClick={() => refreshSession(true)} disabled={disabled}>
                Show session
              </button>
              <button onClick={sensitive} disabled={disabled || !session.signedIn}>
                Change email
              </button>
              <button onClick={() => signIn(true)} disabled={disabled || session.method !== "passkey"}>
                Step up
              </button>
            </div>
            <button className="attack-button" onClick={replay} disabled={disabled || !session.signedIn}>
              Attack: copy the cookie into another browser
            </button>
            <button className="link" onClick={signOut} disabled={disabled || !session.signedIn}>
              Sign out
            </button>
          </section>

          <button className="link" onClick={() => setRunId(newRunId())} disabled={!!busy}>
            Clear the diagram
          </button>
          {message && (
            <p className={`note ${message.tone}`} role="status">
              {message.text}
            </p>
          )}
        </nav>

        <main>
          <SequenceDiagram events={events} selectedId={selected} onSelect={setSelected} />
        </main>

        <Inspector event={events[selectedIndex]} index={selectedIndex} />
      </div>
    </div>
  );
}

function Toggle({ label, checked, onChange }: { label: string; checked: boolean; onChange: (on: boolean) => void }) {
  return (
    <label className="toggle">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span>{label}</span>
    </label>
  );
}
