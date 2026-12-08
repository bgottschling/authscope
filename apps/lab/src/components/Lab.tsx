"use client";

import { browserSupportsWebAuthn, startAuthentication, startRegistration } from "@simplewebauthn/browser";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { Actor, FlowEvent } from "@/shared/events";
import { Inspector } from "./Inspector";
import { SequenceDiagram } from "./SequenceDiagram";
import { Toggle } from "./Toggle";
import { EmailSection } from "./Email";
import { SamlSection } from "./Saml";
import { SmsSection } from "./Sms";
import { TotpSection } from "./Totp";

type Attack = "" | "replay" | "phishing" | "stolen-code" | "edit-token" | "unbound";
type Storage = "argon2id" | "sha256" | "plain";

type PasswordAttack = "leak" | "guess" | "stuff" | "spray" | "enumerate";
type RelayFactor = "totp" | "sms" | "email-code" | "passkey";

const RELAY_CHOICES: readonly (readonly [RelayFactor, string])[] = [
  ["totp", "Password and an authenticator code"],
  ["sms", "Password and a texted code"],
  ["email-code", "Password and an emailed code"],
  ["passkey", "A passkey"],
];

const PASSWORD_ATTACKS: readonly (readonly [PasswordAttack, string])[] = [
  ["leak", "Leak the table and crack it offline"],
  ["guess", "Guess this account's password online"],
  ["stuff", "Credential stuffing: another site's leak"],
  ["spray", "Password spraying: every account"],
  ["enumerate", "Find which usernames exist"],
];

const STORAGE_CHOICES: readonly (readonly [Storage, string])[] = [
  ["argon2id", "Argon2id (the right way)"],
  ["sha256", "SHA-256, no salt"],
  ["plain", "Plain text"],
];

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
  const [pw, setPw] = useState<{ username: string; password: string; storage: Storage; policy: boolean; throttle: boolean; leaky: boolean; attack: PasswordAttack }>({
    username: "alice",
    password: "",
    storage: "argon2id",
    policy: true,
    throttle: true,
    leaky: false,
    attack: "leak",
  });
  const [mfaPending, setMfaPending] = useState(false);
  const [mfaFactors, setMfaFactors] = useState<string[]>([]);
  const [relay, setRelay] = useState<RelayFactor>("totp");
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

  // A magic link or reset opened in another tab changes the session: check when this tab is back in front.
  useEffect(() => {
    const onFocus = () => void refreshSession();
    window.addEventListener("focus", onFocus);
    return () => window.removeEventListener("focus", onFocus);
  }, [refreshSession]);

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

  const notify = useCallback((tone: "ok" | "error", text: string) => setMessage({ tone, text }), []);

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

  const pwRegister = () =>
    run("pw-register", async () => {
      await api("/api/password/register", { runId, username: pw.username, password: pw.password, storage: pw.storage, enforcePolicy: pw.policy, throttled: pw.throttle });
      return `Account ${pw.username} created. Now sign in, or attack it.`;
    });

  const pwSignIn = () =>
    run("pw-login", async () => {
      const r = await api<{ user: string; mfaRequired?: boolean; factors?: string[] }>("/api/password/login", { runId, username: pw.username, password: pw.password, leaky: pw.leaky });
      setMfaPending(!!r.mfaRequired);
      setMfaFactors(r.factors ?? []);
      if (!r.mfaRequired) return `Signed in as ${r.user} with a password.`;
      const asks = (r.factors ?? []).map((f) => (f === "totp" ? "the code from the authenticator app" : "a texted code")).join(", or ");
      return `Password right for ${r.user}. Now ${asks}.`;
    });

  const pwAttack = () =>
    run("pw-attack", async () => {
      const attack = pw.attack;
      const r = await api<{ cracked?: boolean; takenOver?: boolean | string[]; stopped?: string[]; passwordFound?: boolean; throttled?: boolean; guesses?: number; found?: string[] }>("/api/password/attack", {
        runId,
        username: pw.username,
        attack,
        leaky: pw.leaky,
      });
      if (attack === "leak") return r.cracked ? `The attacker cracked ${pw.username}'s password.` : `The attacker didn't crack it in ${r.guesses} guesses; the diagram shows why.`;
      if (attack === "guess") {
        if (r.takenOver) return `The attacker got into ${pw.username} on guess ${r.guesses}.`;
        if (r.passwordFound) return `The attacker found the password on guess ${r.guesses}, but the authenticator stopped them.`;
        return r.throttled ? `Throttling stopped the attacker after ${r.guesses} guesses.` : "No guess worked, but nothing stopped the attacker.";
      }
      if (attack === "enumerate") return r.found?.length ? `The attacker now knows ${r.found.length} real usernames.` : "The answers gave nothing away.";
      const lost = Array.isArray(r.takenOver) ? r.takenOver : [];
      const saved = r.stopped?.length ? ` The code step stopped the attacker at ${r.stopped.join(", ")}.` : "";
      return (lost.length ? `Accounts taken over: ${lost.join(", ")}.` : "No account fell.") + saved;
    });

  const playRelay = () =>
    run("relay", async () => {
      const r = await api<{ takenOver: boolean }>("/api/illustrate/relay", { runId, factor: relay });
      return r.takenOver
        ? "In the illustration, the relay got the session: a one-time code doesn't know which site it was typed into."
        : "In the illustration, the relay got nothing: a passkey only works for the site it was made for.";
    });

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
    setMfaPending(false);
    return "Signed out.";
  });

  const selectedIndex = useMemo(() => events.findIndex((e) => e.id === selected), [events, selected]);
  const disabled = !!busy || !runId;

  return (
    <div className="lab">
      <header className="topbar">
        <div>
          <h1>AuthScope</h1>
          <p>Real passkey, OIDC, SAML, password, authenticator-code, SMS and email sign-ins, drawn step by step.</p>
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
            <h2>Passwords, the older way</h2>
            <p className="hint">Never type a real password here: the lab stores it the way you pick, plain text included, for up to a day.</p>
            <label>
              Username
              <input value={pw.username} onChange={(e) => setPw((p) => ({ ...p, username: e.target.value }))} maxLength={32} autoComplete="off" />
            </label>
            <label>
              Password
              <input
                type="password"
                value={pw.password}
                onChange={(e) => setPw((p) => ({ ...p, password: e.target.value }))}
                maxLength={256}
                autoComplete="off"
                placeholder="15+ characters, or a weak one with the policy off"
              />
            </label>
            <div className="radio" role="radiogroup" aria-label="How the server stores the password">
              {STORAGE_CHOICES.map(([v, l]) => (
                <label key={v}>
                  <input type="radio" name="pw-storage" checked={pw.storage === v} onChange={() => setPw((p) => ({ ...p, storage: v }))} /> {l}
                </label>
              ))}
            </div>
            <Toggle label="Enforce the password policy" checked={pw.policy} onChange={(on) => setPw((p) => ({ ...p, policy: on }))} />
            <Toggle label="Throttle wrong guesses" checked={pw.throttle} onChange={(on) => setPw((p) => ({ ...p, throttle: on }))} />
            <Toggle label="Leaky error messages (say which part was wrong)" checked={pw.leaky} onChange={(on) => setPw((p) => ({ ...p, leaky: on }))} />
            <div className="button-row">
              <button onClick={pwRegister} disabled={disabled || !pw.password}>
                {busy === "pw-register" ? "Working…" : "Create account"}
              </button>
              <button onClick={pwSignIn} disabled={disabled || !pw.password}>
                {busy === "pw-login" ? "Working…" : "Sign in"}
              </button>
            </div>
            <div className="radio" role="radiogroup" aria-label="Password attack">
              {PASSWORD_ATTACKS.map(([v, l]) => (
                <label key={v}>
                  <input type="radio" name="pw-attack" checked={pw.attack === v} onChange={() => setPw((p) => ({ ...p, attack: v }))} /> {l}
                </label>
              ))}
            </div>
            <button className="attack-button" onClick={pwAttack} disabled={disabled}>
              {busy === "pw-attack" ? "Attacking…" : "Run the attack"}
            </button>
            <p className="hint">
              Storage, policy and throttling are fixed when an account is created; leaky messages apply right away. Stuffing, spraying and the username probe add 12
              colleagues to this run first. Accounts belong to this run: clearing the diagram starts over.
            </p>
          </section>

          <TotpSection
            runId={runId}
            username={pw.username}
            signedInAs={session.signedIn ? session : undefined}
            mfaPending={mfaPending && mfaFactors.includes("totp")}
            setMfaPending={setMfaPending}
            busy={busy}
            disabled={disabled}
            run={run}
            api={api}
            local={local}
          />

          <SmsSection
            runId={runId}
            username={pw.username}
            signedInAs={session.signedIn ? session : undefined}
            mfaPending={mfaPending && mfaFactors.includes("sms")}
            setMfaPending={setMfaPending}
            busy={busy}
            disabled={disabled}
            run={run}
            api={api}
            local={local}
          />

          <EmailSection runId={runId} username={pw.username} busy={busy} disabled={disabled} run={run} api={api} local={local} />

          <SamlSection runId={runId} disabled={disabled} busy={busy} run={run} api={api} notify={notify} refreshSession={refreshSession} />

          <section className="flow">
            <h2>Phishing relay (illustrated)</h2>
            <p className="hint">
              A scripted walk-through, drawn on the diagram: a look-alike page passes what you type to the real site in real time. No page is built and
              nothing is sent. The passkey sign-in&apos;s phishing toggle runs the real origin check.
            </p>
            <div className="radio" role="radiogroup" aria-label="What the user signs in with">
              {RELAY_CHOICES.map(([v, l]) => (
                <label key={v}>
                  <input type="radio" name="relay-factor" checked={relay === v} onChange={() => setRelay(v)} /> {l}
                </label>
              ))}
            </div>
            <button onClick={playRelay} disabled={disabled}>
              {busy === "relay" ? "Playing…" : "Play the illustration"}
            </button>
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
