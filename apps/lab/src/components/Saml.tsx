"use client";

import { useEffect, useRef, useState } from "react";
import {
  CHECKS,
  SAFE,
  SAML_ATTACKS,
  attackInfo,
  vulnerable,
  weakened,
  type SamlAttack,
  type SettingKey,
  type SpSettings,
} from "./lab/saml-content";
import type { ResolvedTake, Take } from "./lab/takes";

export type TakeMeta = Partial<Pick<Take, "mode" | "rule" | "title">>;
export type RunFn = (name: string, fn: (takeId: string) => Promise<string | void>, meta?: TakeMeta) => Promise<void>;

interface Props {
  runId: string;
  disabled: boolean;
  busy?: string;
  run: RunFn;
  api: <T>(path: string, body?: unknown) => Promise<T>;
  notify: (tone: "ok" | "error", text: string) => void;
  refreshSession: () => Promise<void>;
  beginTake: (meta: TakeMeta) => string;
  setVerdict: (takeId: string, v: { landed: boolean; headline: string }) => void;
  attack: SamlAttack;
  setAttack: (a: SamlAttack) => void;
  /** The latest SAML attack run, to offer the fix after it. */
  lastAttack?: ResolvedTake;
}

/** A defense read as the check it is: on means the SP is safe from this. */
const defenseLabel = (k: SettingKey) => (k === "allowUnsolicited" ? "Refuse responses the SP didn't ask for" : CHECKS.find(([c]) => c === k)![1]);

function Switch({ label, on, onToggle, strong }: { label: string; on: boolean; onToggle: () => void; strong?: boolean }) {
  return (
    <button role="switch" aria-checked={on} className={`setting${strong ? " strong" : ""}`} onClick={onToggle}>
      <span>{label}</span>
      <span className="state">{on ? "On" : "Off"}</span>
    </button>
  );
}

export function SamlModule(p: Props) {
  const info = attackInfo(p.attack);
  const [s, setS] = useState<SpSettings>(() => vulnerable(p.attack));
  const [hints, setHints] = useState(0);
  const [waiting, setWaiting] = useState<string>();
  // A new attack (picked here, or named in the lab's address) starts from its own careless SP.
  const [setUpFor, setSetUpFor] = useState(p.attack);
  if (setUpFor !== p.attack) {
    setSetUpFor(p.attack);
    setS(vulnerable(p.attack));
    setHints(0);
  }
  const timer = useRef<ReturnType<typeof setInterval>>(undefined);
  const { notify, refreshSession } = p;

  useEffect(() => {
    const onMessage = (m: MessageEvent) => {
      if (m.origin !== window.location.origin || m.data?.type !== "authscope:saml-done") return;
      setWaiting(undefined);
      notify(m.data.ok ? "ok" : "error", m.data.ok ? "SAML sign-in finished." : "The SP refused the SAML response; see the stage.");
      void refreshSession();
    };
    window.addEventListener("message", onMessage);
    return () => window.removeEventListener("message", onMessage);
  }, [notify, refreshSession]);

  useEffect(() => () => clearInterval(timer.current), []);

  const pick = (a: SamlAttack) => {
    p.setAttack(a);
  };

  const open = async (name: string, path: string, title: string) => {
    // Opened first, while the click still counts as a user gesture; pointed at the flow once the settings are saved.
    const w = window.open("about:blank", "authscope-saml", "popup,width=520,height=720");
    if (!w) {
      notify("error", "The pop-up was blocked. Allow pop-ups for this site.");
      return;
    }
    p.beginTake({ mode: "normal", title });
    setWaiting(name);
    try {
      await p.api("/api/saml/settings", { runId: p.runId, settings: s });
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

  const attackWith = (settings: SpSettings) =>
    p.run(
      "saml-attack",
      async (takeId) => {
        setS(settings);
        const r = await p.api<{ accepted: boolean; subject?: string; takenOver: boolean; refusedBy?: string }>("/api/saml/attack", {
          runId: p.runId,
          attack: p.attack,
          settings,
        });
        const headline = r.takenOver
          ? `Signed in as ${r.subject}`
          : r.accepted
            ? `Signed in as ${r.subject}, not who the attacker wanted`
            : `Refused at "${r.refusedBy}"`;
        p.setVerdict(takeId, { landed: r.takenOver, headline });
        return r.takenOver ? `The SP accepted it: the attacker is signed in as ${r.subject}.` : r.accepted ? `Accepted, but as ${r.subject}.` : `Refused at "${r.refusedBy}".`;
      },
      { mode: "attack", rule: info.rule, title: info.title },
    );

  const run = encodeURIComponent(p.runId);
  const spInitiated = [
    { name: "mock", label: "Sign in: lab IdP", path: `/api/saml/start?run=${run}&idp=mock`, title: "Sign-in through the lab IdP" },
    { name: "keycloak", label: "Sign in: Keycloak", path: `/api/saml/start?run=${run}&idp=keycloak`, title: "Sign-in through Keycloak" },
  ];
  const idpInitiated = [
    { name: "mock-idp", label: "Start at the lab IdP", path: `/api/saml/idp-initiated?run=${run}`, title: "Started at the lab IdP" },
    { name: "keycloak-idp", label: "Start at Keycloak", path: `/api/saml/idp-initiated?run=${run}&idp=keycloak`, title: "Started at Keycloak" },
  ];
  const [first, others] = info.needs ? [idpInitiated, spInitiated] : [spInitiated, idpInitiated];

  const allOn = info.defenses.every((k) => !weakened(s, k));
  const allOff = info.defenses.length > 0 && info.defenses.every((k) => weakened(s, k));
  const off = CHECKS.filter(([k]) => weakened(s, k)).length;
  const last = p.lastAttack?.rule === info.rule ? p.lastAttack : undefined;
  const safeDefenses = Object.fromEntries(info.defenses.map((k) => [k, SAFE[k]]));
  const weakDefenses = Object.fromEntries(info.defenses.map((k) => [k, !SAFE[k]]));
  const toggle = (k: SettingKey) => setS((v) => ({ ...v, [k]: weakened(v, k) ? SAFE[k] : !SAFE[k] }));

  return (
    <>
      <div className="attack-head">
        <p className="eyebrow-row">
          <span>Attack</span>
          <code>{info.rule}</code>
        </p>
        <h2>{info.title}</h2>
        <p>
          <strong>Goal:</strong> {info.goal}
        </p>
        <p className="how">{info.how}</p>
      </div>

      <section className="block">
        <h3>
          <span className="n">1</span> Watch the normal run
        </h3>
        <p className="hint">
          {info.needs ?? "You sign in through the lab IdP and nobody touches the message. The lab IdP asks for no password: it signs whatever name you type."}
        </p>
        <div className="button-row">
          {first.map((b, i) => (
            <button key={b.name} className={i === 0 ? "primary" : "secondary"} onClick={() => open(b.name, b.path, b.title)} disabled={p.disabled || !!waiting}>
              {waiting === b.name ? "Waiting for the pop-up…" : b.label}
            </button>
          ))}
        </div>
        <details className="more">
          <summary>Other ways to sign in</summary>
          <div className="button-row">
            {others.map((b) => (
              <button key={b.name} className="secondary" onClick={() => open(b.name, b.path, b.title)} disabled={p.disabled || !!waiting}>
                {waiting === b.name ? "Waiting…" : b.label}
              </button>
            ))}
          </div>
          <p className="hint">Starting at the IdP sends a response no request asked for (SAML-08). The SP takes it only when it accepts IdP-initiated responses.</p>
        </details>
      </section>

      <section className="block">
        <h3>
          <span className="n">2</span> {info.defenses.length > 1 ? "The checks that stop it" : "The check that stops it"}
        </h3>
        {info.defenses.length === 0 ? (
          <p className="hint">None to switch off: the lab refuses any DOCTYPE before it parses the XML.</p>
        ) : (
          <>
            {info.defenses.map((k) => (
              <Switch key={k} strong label={defenseLabel(k)} on={!weakened(s, k)} onToggle={() => toggle(k)} />
            ))}
            <p className="hint">{allOff ? "Off, as on a careless SP: the attack should land." : allOn ? "On: the attack should be refused." : "Partly on."}</p>
          </>
        )}
      </section>

      <section className="block">
        <h3>
          <span className="n">3</span> Attack, then fix
        </h3>
        <button className="attack-cta" onClick={() => attackWith(s)} disabled={p.disabled}>
          {p.busy === "saml-attack" ? "Attacking…" : "Run the attack"}
        </button>
        {last && info.defenses.length > 0 && last.verdict?.landed && (
          <button className="fix-cta" onClick={() => attackWith({ ...s, ...safeDefenses })} disabled={p.disabled}>
            Switch the check on and run it again
          </button>
        )}
        {last && info.defenses.length > 0 && last.verdict && !last.verdict.landed && allOn && (
          <button className="secondary" onClick={() => attackWith({ ...s, ...weakDefenses })} disabled={p.disabled}>
            Switch it off and run it again
          </button>
        )}
        <div className="hints">
          {info.hints.slice(0, hints).map((h) => (
            <p key={h} className="hint-text">
              {h}
            </p>
          ))}
          {hints < info.hints.length && (
            <button className="link" onClick={() => setHints((n) => n + 1)}>
              {hints === 0 ? "Need a hint?" : "Another hint"} ({hints + 1} of {info.hints.length})
            </button>
          )}
        </div>
      </section>

      <section className="block">
        <h3>All SAML attacks</h3>
        <ul className="attack-list">
          {SAML_ATTACKS.map((a) => (
            <li key={a.id}>
              <button aria-pressed={a.id === p.attack} onClick={() => pick(a.id)}>
                <code>{a.rule}</code>
                <span>{a.title}</span>
              </button>
            </li>
          ))}
        </ul>
      </section>

      <details className="block more">
        <summary>All the SP&apos;s checks{off ? ` (${off} weakened)` : ""}</summary>
        {CHECKS.map(([k]) => (
          <Switch key={k} label={defenseLabel(k)} on={!weakened(s, k)} onToggle={() => toggle(k)} />
        ))}
        <p className="hint">Picking an attack sets these to a careless SP with only that attack&apos;s checks off.</p>
      </details>
    </>
  );
}
