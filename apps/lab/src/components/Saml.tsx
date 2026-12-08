"use client";

import { useEffect, useRef, useState } from "react";
import { Toggle } from "./Toggle";

type SamlAttack = "unsigned" | "wrap" | "comment" | "own-key" | "audience" | "replay" | "expired" | "xxe";

interface Settings {
  requireSignature: boolean;
  signedElementOnly: boolean;
  fullNameIdText: boolean;
  replayCache: boolean;
  checkAudience: boolean;
  checkTime: boolean;
  pinnedKey: boolean;
  allowUnsolicited: boolean;
}

const SAFE: Settings = {
  requireSignature: true,
  signedElementOnly: true,
  fullNameIdText: true,
  replayCache: true,
  checkAudience: true,
  checkTime: true,
  pinnedKey: true,
  allowUnsolicited: false,
};

const CHECKS: readonly (readonly [keyof Settings, string])[] = [
  ["requireSignature", "Require a signature"],
  ["signedElementOnly", "Read only the assertion the signature covers"],
  ["pinnedKey", "Verify with the IdP's key, not one in the message"],
  ["checkAudience", "Check audience and recipient"],
  ["checkTime", "Check the time window"],
  ["replayCache", "Remember assertion IDs (replay cache)"],
  ["fullNameIdText", "Read the whole NameID"],
  ["allowUnsolicited", "Accept IdP-initiated responses"],
];

const ATTACKS: readonly (readonly [SamlAttack, string])[] = [
  ["unsigned", "Delete the signature, claim admin"],
  ["wrap", "Signature wrapping: an unsigned admin assertion first"],
  ["own-key", "Sign it with the attacker's own key"],
  ["comment", "A comment in the NameID (admin<!---->.evil)"],
  ["audience", "Admin's assertion for another app"],
  ["replay", "Replay your last response"],
  ["expired", "Replay it an hour later"],
  ["xxe", "A DOCTYPE with an external entity (XXE)"],
];

interface Props {
  runId: string;
  disabled: boolean;
  busy?: string;
  run: (name: string, fn: () => Promise<string | void>) => Promise<void>;
  api: <T>(path: string, body?: unknown) => Promise<T>;
  notify: (tone: "ok" | "error", text: string) => void;
  refreshSession: () => Promise<void>;
}

export function SamlSection({ runId, disabled, busy, run, api, notify, refreshSession }: Props) {
  const [s, setS] = useState<Settings>(SAFE);
  const [attack, setAttack] = useState<SamlAttack>("wrap");
  const [waiting, setWaiting] = useState<string>();
  const timer = useRef<ReturnType<typeof setInterval>>(undefined);

  useEffect(() => {
    const onMessage = (m: MessageEvent) => {
      if (m.origin !== window.location.origin || m.data?.type !== "authscope:saml-done") return;
      setWaiting(undefined);
      notify(m.data.ok ? "ok" : "error", m.data.ok ? "SAML sign-in finished." : "The SP refused the SAML response; see the diagram.");
      void refreshSession();
    };
    window.addEventListener("message", onMessage);
    return () => window.removeEventListener("message", onMessage);
  }, [notify, refreshSession]);

  useEffect(() => () => clearInterval(timer.current), []);

  const open = async (name: string, path: string) => {
    // Opened first, while the click still counts as a user gesture; pointed at the flow once the settings are saved.
    const w = window.open("about:blank", "authscope-saml", "popup,width=520,height=720");
    if (!w) {
      notify("error", "The pop-up was blocked. Allow pop-ups for this site.");
      return;
    }
    setWaiting(name);
    try {
      await api("/api/saml/settings", { runId, settings: s });
      w.location.href = path;
    } catch (e) {
      w.close();
      setWaiting(undefined);
      notify("error", (e as Error).message);
      return;
    }
    clearInterval(timer.current);
    timer.current = setInterval(() => {
      if (w.closed) {
        clearInterval(timer.current);
        setWaiting(undefined);
        void refreshSession();
      }
    }, 500);
  };

  const runAttack = () =>
    run("saml-attack", async () => {
      const r = await api<{ accepted: boolean; subject?: string; takenOver: boolean; refusedBy?: string }>("/api/saml/attack", { runId, attack, settings: s });
      if (r.takenOver) return `The SP accepted it: the attacker is signed in as ${r.subject}.`;
      if (r.accepted) return `Accepted, but as ${r.subject}: the attack didn't get what it wanted.`;
      return `Refused at "${r.refusedBy}".`;
    });

  const off = CHECKS.filter(([k]) => (k === "allowUnsolicited" ? s[k] : !s[k])).length;

  return (
    <section className="flow">
      <h2>SAML 2.0</h2>
      <p className="hint">
        The lab is the service provider. Sign in through Keycloak (its own password) or the lab&apos;s mock IdP (no password: it signs whatever name you give). The
        attacks change a real signed response and post it to the same endpoint.
      </p>
      <div className="button-row">
        <button onClick={() => open("mock", `/api/saml/start?run=${encodeURIComponent(runId)}&idp=mock`)} disabled={disabled || !!waiting}>
          {waiting === "mock" ? "Waiting for the pop-up…" : "Sign in: lab IdP"}
        </button>
        <button onClick={() => open("keycloak", `/api/saml/start?run=${encodeURIComponent(runId)}&idp=keycloak`)} disabled={disabled || !!waiting}>
          {waiting === "keycloak" ? "Waiting for the pop-up…" : "Sign in: Keycloak"}
        </button>
      </div>
      <div className="button-row">
        <button onClick={() => open("mock-idp", `/api/saml/idp-initiated?run=${encodeURIComponent(runId)}`)} disabled={disabled || !!waiting}>
          Start at the lab IdP
        </button>
        <button onClick={() => open("keycloak-idp", `/api/saml/idp-initiated?run=${encodeURIComponent(runId)}&idp=keycloak`)} disabled={disabled || !!waiting}>
          Start at Keycloak
        </button>
      </div>

      <h3>The SP&apos;s checks{off ? ` (${off} weakened)` : ""}</h3>
      {CHECKS.map(([k, label]) => (
        <Toggle key={k} label={label} checked={s[k]} onChange={(on) => setS((p) => ({ ...p, [k]: on }))} />
      ))}

      <div className="radio" role="radiogroup" aria-label="SAML attack">
        {ATTACKS.map(([v, l]) => (
          <label key={v}>
            <input type="radio" name="saml-attack" checked={attack === v} onChange={() => setAttack(v)} /> {l}
          </label>
        ))}
      </div>
      <button className="attack-button" onClick={runAttack} disabled={disabled}>
        {busy === "saml-attack" ? "Attacking…" : "Run the attack"}
      </button>
      <p className="hint">Each attack works only with its check off. Replay needs a sign-in first; IdP-initiated sign-in needs that last check on.</p>
    </section>
  );
}
