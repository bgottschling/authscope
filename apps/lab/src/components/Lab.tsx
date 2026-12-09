"use client";

import { browserSupportsWebAuthn, startAuthentication, startRegistration } from "@simplewebauthn/browser";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { Actor, FlowEvent } from "@/shared/events";
import { EmailSection } from "./Email";
import { InfoPane } from "./lab/InfoPane";
import { CompareInspector, StepInspector } from "./lab/Inspector";
import { CONTINUES, DEFAULT_MODULE, MODULES, isAttackAction, isModule, type ModuleId, type Term } from "./lab/modules";
import { usePlayer } from "./lab/player";
import { SAML_ATTACKS, SAML_TERMS, attackInfo, type SamlAttack } from "./lab/saml-content";
import { Stage, type View } from "./lab/Stage";
import { decidingIndex, loadTakes, matchStep, resolve, saveTakes, type Mode, type Prediction, type ResolvedTake, type Take } from "./lab/takes";
import { SamlModule, type TakeMeta } from "./Saml";
import { SmsSection } from "./Sms";
import { Toggle } from "./Toggle";
import { TotpSection } from "./Totp";
import { Wordmark } from "./Wordmark";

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

const TERMS: Partial<Record<ModuleId, readonly Term[]>> = { saml: SAML_TERMS };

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

function findLast<T>(xs: readonly T[], f: (x: T) => boolean): T | undefined {
  for (let i = xs.length - 1; i >= 0; i--) if (f(xs[i]!)) return xs[i];
  return undefined;
}

export function Lab({ rpId, origin, phishingOrigin, mailUrl }: { rpId: string; origin: string; phishingOrigin: string; mailUrl: string }) {
  const [runId, setRunId] = useState<string>("");
  const [events, setEvents] = useState<FlowEvent[]>([]);
  const [takes, setTakes] = useState<Take[]>([]);
  const [module, setModuleState] = useState<ModuleId>(DEFAULT_MODULE);
  const [view, setView] = useState<View>("normal");
  const [expert, setExpert] = useState(false);
  const [reduced, setReduced] = useState(false);
  const [compareSel, setCompareSel] = useState<{ side: Mode; index: number }>({ side: "attack", index: -1 });
  const [samlAttack, setSamlAttack] = useState<SamlAttack>("wrap");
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
  const assigned = useRef(new Set<string>());
  const moduleRef = useRef<ModuleId>(module);
  const switched = useRef(new Set<string>());
  const oidcIntent = useRef<"signin" | "register">("signin");

  useEffect(() => {
    const saved = sessionStorage.getItem("authscope-run");
    setRunId(saved ?? newRunId());
    setSupported(browserSupportsWebAuthn());
    setReduced(window.matchMedia("(prefers-reduced-motion: reduce)").matches);
    setExpert(localStorage.getItem("authscope-expert") === "1");
    const query = new URLSearchParams(window.location.search);
    const m = query.get("module");
    if (isModule(m)) {
      setModuleState(m);
      moduleRef.current = m;
    }
    const a = query.get("attack");
    if (m === "saml" && SAML_ATTACKS.some((x) => x.id === a)) setSamlAttack(a as SamlAttack);
  }, []);

  const setModule = (m: ModuleId) => {
    setModuleState(m);
    moduleRef.current = m;
    setView("normal");
    setMessage(undefined);
    const url = new URL(window.location.href);
    url.searchParams.set("module", m);
    window.history.replaceState(null, "", url);
  };

  /** Adds an event to the run that was open when it arrived. History replayed on reconnect stays with its own run. */
  const attach = useCallback((e: FlowEvent) => {
    if (assigned.current.has(e.id)) return;
    setTakes((prev) => {
      const last = prev.at(-1);
      if (!last || e.at < last.startedAt - 1000) return prev;
      assigned.current.add(e.id);
      return [...prev.slice(0, -1), { ...last, eventIds: [...last.eventIds, e.id] }];
    });
  }, []);

  useEffect(() => {
    if (!runId) return;
    sessionStorage.setItem("authscope-run", runId);
    seen.current = new Set();
    const loaded = loadTakes(runId);
    assigned.current = new Set(loaded.flatMap((t) => t.eventIds));
    setTakes(loaded);
    setEvents([]);
    const es = new EventSource(`/api/events?run=${encodeURIComponent(runId)}`);
    es.addEventListener("flow", (m) => {
      const e = JSON.parse((m as MessageEvent).data) as FlowEvent;
      if (seen.current.has(e.id)) return;
      seen.current.add(e.id);
      setEvents((prev) => [...prev, e]);
      attach(e);
    });
    return () => es.close();
  }, [runId, attach]);

  useEffect(() => {
    if (runId) saveTakes(runId, takes);
  }, [runId, takes]);

  const beginTake = useCallback((meta: TakeMeta = {}) => {
    const id = newRunId();
    setTakes((prev) => [...prev, { id, module: moduleRef.current, eventIds: [], startedAt: Date.now(), ...meta }]);
    setView(meta.mode ?? "normal");
    return id;
  }, []);

  const setVerdict = useCallback((id: string, verdict: { landed: boolean; headline: string }) => {
    setTakes((prev) => prev.map((t) => (t.id === id ? { ...t, verdict } : t)));
  }, []);

  const predict = useCallback((id: string, prediction: Prediction) => {
    setTakes((prev) => prev.map((t) => (t.id === id ? { ...t, prediction } : t)));
  }, []);

  const local = useCallback(
    (from: Actor, to: Actor, label: string, payload?: Record<string, unknown>, status?: FlowEvent["status"]) => {
      const e: FlowEvent = { id: `local-${newRunId()}`, runId, at: Date.now(), from, to, label, kind: from === "browser" ? "request" : "response", payload, status };
      seen.current.add(e.id);
      setEvents((prev) => [...prev, e]);
      attach(e);
    },
    [runId, attach],
  );

  const refreshSession = useCallback(
    async (emitRun = false) => {
      const s = await api<SessionInfo>(`/api/session${emitRun ? `?run=${runId}` : ""}`, undefined, "GET").catch(() => ({ signedIn: false }));
      setSession(s);
    },
    [runId],
  );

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
          : { tone: "error", text: `OIDC ${signUp ? "sign-up" : "sign-in"} stopped; see the stage.` },
      );
      void refreshSession();
    };
    window.addEventListener("message", onMessage);
    return () => window.removeEventListener("message", onMessage);
  }, [refreshSession]);

  const run = async (name: string, fn: (takeId: string) => Promise<string | void>, meta?: TakeMeta) => {
    const open = takes.at(-1);
    const takeId = CONTINUES.has(name) && open && open.module === moduleRef.current ? open.id : beginTake({ mode: isAttackAction(name) ? "attack" : undefined, ...meta });
    setBusy(name);
    setMessage(undefined);
    try {
      const text = await fn(takeId);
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

  // ---------- What the stage shows ----------

  const byId = useMemo(() => new Map(events.map((e) => [e.id, e])), [events]);
  const runs = useMemo(() => takes.filter((t) => t.module === module).map((t) => resolve(t, byId)), [takes, module, byId]);
  const normalRun = findLast(runs, (t) => t.mode === "normal" && t.events.length > 0);
  const attackRun = findLast(runs, (t) => t.mode === "attack" && t.events.length > 0);
  const shown: ResolvedTake | undefined = view === "attack" ? attackRun : view === "normal" ? normalRun : undefined;
  const gate = shown?.mode === "attack" && !expert && !shown.prediction ? decidingIndex(shown.events) : undefined;
  const player = usePlayer(shown, { gate, expert });

  // A run that turns out to be an attack (its events say so) brings the after-dark stage with it, once.
  const newest = runs.at(-1);
  useEffect(() => {
    if (newest && newest.mode === "attack" && newest.events.length && !switched.current.has(newest.id)) {
      switched.current.add(newest.id);
      setView("attack");
    }
  }, [newest]);

  const comparePair = useMemo(() => {
    if (!normalRun || !attackRun) return { normal: -1, attack: -1 };
    const { side, index } = compareSel;
    if (index < 0) {
      const d = decidingIndex(attackRun.events);
      return { attack: d, normal: matchStep(attackRun.events, d, normalRun.events) };
    }
    return side === "normal"
      ? { normal: index, attack: matchStep(normalRun.events, index, attackRun.events) }
      : { attack: index, normal: matchStep(attackRun.events, index, normalRun.events) };
  }, [normalRun, attackRun, compareSel]);

  const dark = view === "attack";
  const moduleLabel = MODULES.find((m) => m.id === module)!.label;

  // ---------- The flows ----------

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
    }, attackOf("register") === "replay" ? { mode: "attack" } : undefined);

  const signIn = (stepUp = false) =>
    run(stepUp ? "stepup" : "login", async () => {
      const optionsJSON = await api<Parameters<typeof startAuthentication>[0]["optionsJSON"]>("/api/passkey/login/options", { runId, stepUp });
      local("browser", "authenticator", "navigator.credentials.get()", { rpId: optionsJSON.rpId, challenge: optionsJSON.challenge, userVerification: optionsJSON.userVerification });
      const response = await startAuthentication({ optionsJSON });
      local("authenticator", "browser", "Signs challenge + origin with the private key", { credentialId: response.id, userHandle: response.response.userHandle });
      const r = await api<{ user?: string; verifiedPerson?: boolean }>("/api/passkey/login/verify", { runId, response, stepUp, attack: stepUp ? undefined : attackOf("login") || undefined });
      return stepUp ? "Step-up passed." : `Signed in as ${r.user}${r.verifiedPerson ? ", a verified person" : ""}.`;
    }, !stepUp && attackOf("login") ? { mode: "attack" } : undefined);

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
    beginTake({ mode: a ? "attack" : "normal" });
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
      if (attack === "leak") return r.cracked ? `The attacker cracked ${pw.username}'s password.` : `The attacker didn't crack it in ${r.guesses} guesses; the stage shows why.`;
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

  const verify = () =>
    run("verify", async () => {
      await api("/api/verifier", { runId, attack: attackOf("verify") || undefined });
      return "Claim issued. Sign in with your passkey to see the binding check.";
    }, attackOf("verify") ? { mode: "attack" } : undefined);

  const sensitive = () =>
    run("sensitive", async () => {
      await api("/api/session/sensitive", { runId });
      return "Sensitive action allowed.";
    });

  const replay = () =>
    run("replay", async () => {
      await api("/api/session/replay", { runId });
    });

  const showSession = () => run("show-session", () => refreshSession(true));

  const signOut = () =>
    run("signout", async () => {
      await api("/api/session", {}, "DELETE");
      setMfaPending(false);
      return "Signed out.";
    });

  const disabled = !!busy || !runId;

  // ---------- The left pane, per module ----------

  const account = (
    <section className="block">
      <h3>The password account</h3>
      <p className="hint">Never type a real password here: the lab stores it the way the Passwords module says, plain text included, for up to a day.</p>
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
      <div className="button-row">
        <button className="secondary" onClick={pwRegister} disabled={disabled || !pw.password}>
          {busy === "pw-register" ? "Working…" : "Create account"}
        </button>
        <button className="primary" onClick={pwSignIn} disabled={disabled || !pw.password}>
          {busy === "pw-login" ? "Working…" : "Sign in"}
        </button>
      </div>
    </section>
  );

  const controls: Record<ModuleId, React.ReactNode> = {
    passwords: (
      <>
        {account}
        <section className="block">
          <h3>How the server keeps it</h3>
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
          <p className="hint">Storage, policy and throttling are fixed when an account is created; leaky messages apply right away.</p>
        </section>
        <section className="block">
          <h3>Attack</h3>
          <div className="radio" role="radiogroup" aria-label="Password attack">
            {PASSWORD_ATTACKS.map(([v, l]) => (
              <label key={v}>
                <input type="radio" name="pw-attack" checked={pw.attack === v} onChange={() => setPw((p) => ({ ...p, attack: v }))} /> {l}
              </label>
            ))}
          </div>
          <button className="attack-cta" onClick={pwAttack} disabled={disabled}>
            {busy === "pw-attack" ? "Attacking…" : "Run the attack"}
          </button>
          <p className="hint">Stuffing, spraying and the username probe add 12 colleagues to this run first. Accounts belong to this run: clearing the stage starts over.</p>
        </section>
      </>
    ),
    totp: (
      <>
        {account}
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
      </>
    ),
    sms: (
      <>
        {account}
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
      </>
    ),
    email: <EmailSection runId={runId} username={pw.username} busy={busy} disabled={disabled} run={run} api={api} local={local} />,
    oidc: (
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
          <button className={attackOf("oidc") ? "attack-cta" : "primary"} onClick={() => oidc("signin")} disabled={disabled}>
            {busy === "oidc" ? "Waiting for the pop-up…" : attackOf("oidc") ? "Sign in, under attack" : "Sign in with Keycloak"}
          </button>
          <button className="secondary" onClick={() => oidc("register")} disabled={disabled}>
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
    ),
    saml: (
      <SamlModule
        runId={runId}
        disabled={disabled}
        busy={busy}
        run={run}
        api={api}
        notify={notify}
        refreshSession={refreshSession}
        beginTake={beginTake}
        setVerdict={setVerdict}
        attack={samlAttack}
        setAttack={setSamlAttack}
        lastAttack={attackRun && (expert || attackRun.prediction) ? attackRun : undefined}
      />
    ),
    passkeys: (
      <>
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
          <button className={attackOf("register") ? "attack-cta" : "primary"} onClick={register} disabled={disabled}>
            {busy === "register" ? "Working…" : attackOf("register") === "replay" ? "Replay" : "Register a passkey"}
          </button>
        </section>
        <section className="flow">
          <h2>Passkey sign-in</h2>
          <Toggle label={`Phishing: relay from ${new URL(phishingOrigin).host}`} checked={attackOf("login") === "phishing"} onChange={(on) => setAttack("login", on ? "phishing" : "")} />
          <button className={attackOf("login") ? "attack-cta" : "primary"} onClick={() => signIn(false)} disabled={disabled}>
            {busy === "login" ? "Working…" : "Sign in with a passkey"}
          </button>
        </section>
        <section className="flow">
          <h2>Verified identity (mock)</h2>
          <p className="hint">Binds a signed &quot;IAL2&quot; claim to the passkey you signed in with. Nothing real is checked.</p>
          <Toggle label="Bind the claim to a different key" checked={attackOf("verify") === "unbound"} onChange={(on) => setAttack("verify", on ? "unbound" : "")} />
          <button className="secondary" onClick={verify} disabled={disabled || session.method !== "passkey"}>
            Verify me
          </button>
        </section>
      </>
    ),
    relay: (
      <section className="flow">
        <h2>Phishing relay (illustrated)</h2>
        <p className="hint">
          A scripted walk-through: a look-alike page passes what you type to the real site in real time. No page is built and nothing is sent. The passkey
          module&apos;s phishing toggle runs the real origin check.
        </p>
        <div className="radio" role="radiogroup" aria-label="What the user signs in with">
          {RELAY_CHOICES.map(([v, l]) => (
            <label key={v}>
              <input type="radio" name="relay-factor" checked={relay === v} onChange={() => setRelay(v)} /> {l}
            </label>
          ))}
        </div>
        <button className="attack-cta" onClick={playRelay} disabled={disabled}>
          {busy === "relay" ? "Playing…" : "Play the illustration"}
        </button>
      </section>
    ),
    session: (
      <section className="flow">
        <h2>Session after sign-in</h2>
        <p className="hint">Sign in in any module first. These act on the session cookie it set.</p>
        <div className="button-row">
          <button className="secondary" onClick={showSession} disabled={disabled}>
            Show session
          </button>
          <button className="secondary" onClick={sensitive} disabled={disabled || !session.signedIn}>
            Change email
          </button>
          <button className="secondary" onClick={() => signIn(true)} disabled={disabled || session.method !== "passkey"}>
            Step up
          </button>
        </div>
        <button className="attack-cta" onClick={replay} disabled={disabled || !session.signedIn}>
          Attack: copy the cookie into another browser
        </button>
        <button className="link" onClick={signOut} disabled={disabled || !session.signedIn}>
          Sign out
        </button>
      </section>
    ),
  };

  const current = shown?.events[player.step];
  const against = shown?.mode === "attack" ? { hasNormal: Boolean(normalRun), event: normalRun ? normalRun.events[matchStep(shown.events, player.step, normalRun.events)] : undefined } : undefined;

  return (
    <div className="lab" data-theme={dark ? "dark" : "light"} data-reduced={reduced ? "true" : "false"}>
      <header className="topbar">
        <a href="/" className="home" aria-label="AuthScope: back to the introduction">
          <Wordmark size={17} dark={dark} />
        </a>
        <nav aria-label="Modules" className="modules">
          {MODULES.map((m) => (
            <button key={m.id} aria-current={m.id === module ? "page" : undefined} onClick={() => setModule(m.id)}>
              {m.label}
            </button>
          ))}
        </nav>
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
        <a href="/method" className="topbar-link">Method</a>
        <button
          role="switch"
          aria-checked={expert}
          className="switch"
          onClick={() => {
            localStorage.setItem("authscope-expert", expert ? "0" : "1");
            setExpert(!expert);
          }}
          title="Skip the walk-through: runs jump to their end, with no predictions"
        >
          <span aria-hidden="true" className="knob" />
          Expert
        </button>
      </header>

      <div className="columns">
        <aside className="pane controls" aria-label={`${moduleLabel}: controls`}>
          {controls[module]}
          {message && !(dark && player.waiting) && (
            <p className={`note ${message.tone}`} role="status">
              {message.text}
            </p>
          )}
          <button className="link" onClick={() => setRunId(newRunId())} disabled={!!busy}>
            Clear the stage and start a new lab run
          </button>
        </aside>

        <main className="center">
          <Stage
            view={view}
            setView={(v) => {
              setView(v);
              setCompareSel({ side: "attack", index: -1 });
            }}
            moduleLabel={moduleLabel}
            normal={normalRun}
            attack={attackRun}
            player={player}
            expert={expert}
            reduced={reduced}
            setReduced={setReduced}
            onPredict={predict}
            compare={comparePair}
            onCompareSelect={(side, index) => setCompareSel({ side, index })}
          />
          {view === "compare" ? (
            <CompareInspector a={normalRun?.events[comparePair.normal]} b={attackRun?.events[comparePair.attack]} />
          ) : (
            <StepInspector event={current} index={player.step} total={shown?.events.length ?? 0} against={against} />
          )}
        </main>

        <InfoPane
          module={module}
          take={shown}
          player={player}
          terms={TERMS[module] ?? []}
          rule={module === "saml" ? attackInfo(samlAttack).rule : undefined}
          expert={expert}
          compare={view === "compare"}
        />
      </div>
    </div>
  );
}
