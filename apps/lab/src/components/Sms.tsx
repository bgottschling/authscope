"use client";

import { useCallback, useEffect, useState } from "react";
import type { Actor, FlowEvent } from "@/shared/events";
import { Toggle } from "./Toggle";

type SmsAttack = "sim-swap" | "flood";

const SMS_ATTACKS: readonly (readonly [SmsAttack, string])[] = [
  ["sim-swap", "SIM swap: the attacker takes the number"],
  ["flood", "Ask for texts in a loop (cost and flooding)"],
];

interface PhoneView {
  phone?: string | null;
  confirmed?: boolean;
  service?: "ok" | "lost" | "none";
  messages: { id: string; body: string; at: number }[];
}

interface Props {
  runId: string;
  username: string;
  signedInAs?: { subject?: string; method?: string };
  /** The code step is open and accepts a texted code. */
  mfaPending: boolean;
  setMfaPending: (v: boolean) => void;
  busy?: string;
  disabled: boolean;
  run: (name: string, fn: () => Promise<string | void>) => Promise<void>;
  api: <T>(path: string, body?: unknown) => Promise<T>;
  local: (from: Actor, to: Actor, label: string, payload?: Record<string, unknown>, status?: FlowEvent["status"]) => void;
}

export function SmsSection({ runId, username, signedInAs, mfaPending, setMfaPending, busy, disabled, run, api, local }: Props) {
  const [s, setS] = useState({ simCheck: true, limited: true });
  const [code, setCode] = useState("");
  const [attack, setAttack] = useState<SmsAttack>("sim-swap");
  const [phone, setPhone] = useState<PhoneView>({ messages: [] });
  const [pendingConfirm, setPendingConfirm] = useState(false);

  const refresh = useCallback(async () => {
    if (!runId || !username) return;
    const r = await fetch(`/api/sms/phone?run=${encodeURIComponent(runId)}&username=${encodeURIComponent(username)}`, { cache: "no-store" });
    if (r.ok) setPhone((await r.json()) as PhoneView);
  }, [runId, username]);

  useEffect(() => {
    setPendingConfirm(false);
    setCode("");
    setPhone({ messages: [] });
    void refresh();
    const t = setInterval(() => void refresh(), 3000);
    return () => clearInterval(t);
  }, [refresh]);

  const act = (name: string, fn: () => Promise<string | void>) =>
    run(name, async () => {
      try {
        return await fn();
      } finally {
        setTimeout(() => void refresh(), 300);
      }
    });

  const signedInWithPassword = !!signedInAs?.method?.startsWith("password") && signedInAs.subject?.toLowerCase() === username.toLowerCase();

  const addPhone = () =>
    act("sms-enroll", async () => {
      const r = await api<{ phone: string }>("/api/sms/enroll", { runId, ...s });
      setPendingConfirm(true);
      return `A code is on its way to ${r.phone}. Type it back to confirm the phone.`;
    });

  const confirm = () =>
    act("sms-confirm", async () => {
      await api("/api/sms/confirm", { runId, code });
      setPendingConfirm(false);
      setCode("");
      return "Phone confirmed. Sign out and in again: after the password, ask for a text.";
    });

  const textMe = () =>
    act("sms-send", async () => {
      const r = await api<{ ending: string }>("/api/sms/send", { runId, ...s });
      return `Code texted to the number ending ${r.ending}.`;
    });

  const verify = () =>
    act("sms-verify", async () => {
      const r = await api<{ user: string }>("/api/sms/verify", { runId, code });
      setMfaPending(false);
      setCode("");
      return `Signed in as ${r.user} with a password and a texted code.`;
    });

  const restore = () =>
    act("sms-restore", async () => {
      await api("/api/sms/restore", { runId, username });
      return "The number is back on your SIM.";
    });

  const runAttack = () =>
    act("sms-attack", async () => {
      const r = await api<{ takenOver?: boolean; blocked?: boolean; limited?: boolean; sent?: number; stopped?: boolean }>("/api/sms/attack", { runId, username, attack, ...s });
      if (attack === "sim-swap") {
        if (r.takenOver) return `The attacker moved the number to their SIM and signed in as ${username} with the texted code.`;
        return r.blocked ? "The number moved, but the app asked the carrier first and texted no code." : "The send limit stopped the texts.";
      }
      return r.stopped ? `Stopped after ${r.sent} ${r.sent === 1 ? "text" : "texts"}.` : `${r.sent} texts sent, and nothing stopped them.`;
    });

  const useCode = (body: string) => {
    const c = body.match(/\b(\d{6})\b/)?.[1];
    if (!c) return;
    setCode(c);
    local("carrier", "browser", `Reads the code in the text: ${c}`);
  };

  return (
    <section className="flow">
      <h2>Text messages (SMS), simulated</h2>
      <p className="hint">
        A second factor for the password account above, over a pretend phone network: no real text is sent, and every number is a made-up 555-01xx one.
      </p>
      <Toggle label="Ask the carrier about a recent SIM change first" checked={s.simCheck} onChange={(on) => setS((p) => ({ ...p, simCheck: on }))} />
      <Toggle label="Limit texts: 3 per 10 minutes per number" checked={s.limited} onChange={(on) => setS((p) => ({ ...p, limited: on }))} />
      <button onClick={addPhone} disabled={disabled || !signedInWithPassword}>
        {busy === "sms-enroll" ? "Working…" : "Add a phone"}
      </button>

      <div className="phone" aria-label="Simulated phone">
        <div className="phone-status">
          <span>{phone.phone ?? "No phone yet"}</span>
          <span data-lost={phone.service === "lost"}>{phone.phone ? (phone.service === "lost" ? "No service · SOS only" : "Lab Mobile") : ""}</span>
        </div>
        {phone.messages.length === 0 && <p className="hint">Texts to this account&apos;s number show up here.</p>}
        <ul>
          {phone.messages.map((m) => (
            <li key={m.id}>
              <p>{m.body}</p>
              <div className="phone-meta">
                <time>{new Date(m.at).toLocaleTimeString()}</time>
                {/\b\d{6}\b/.test(m.body) && (
                  <button className="link" onClick={() => useCode(m.body)}>
                    Use this code
                  </button>
                )}
              </div>
            </li>
          ))}
        </ul>
        {phone.service === "lost" && (
          <button className="link" onClick={restore} disabled={disabled}>
            Get my number back
          </button>
        )}
      </div>

      <label>
        Code from the text
        <input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" maxLength={6} placeholder="6 digits" />
      </label>
      <div className="button-row">
        <button onClick={confirm} disabled={disabled || !pendingConfirm || code.length !== 6}>
          {busy === "sms-confirm" ? "Working…" : "Confirm phone"}
        </button>
        <button onClick={textMe} disabled={disabled || !mfaPending}>
          {busy === "sms-send" ? "Sending…" : "Text me a code"}
        </button>
        <button onClick={verify} disabled={disabled || !mfaPending || code.length !== 6}>
          {busy === "sms-verify" ? "Working…" : "Sign in with the code"}
        </button>
      </div>

      <div className="radio" role="radiogroup" aria-label="SMS attack">
        {SMS_ATTACKS.map(([v, l]) => (
          <label key={v}>
            <input type="radio" name="sms-attack" checked={attack === v} onChange={() => setAttack(v)} /> {l}
          </label>
        ))}
      </div>
      <button className="attack-button" onClick={runAttack} disabled={disabled}>
        {busy === "sms-attack" ? "Attacking…" : "Run the attack"}
      </button>
    </section>
  );
}
