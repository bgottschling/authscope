"use client";

import * as otp from "@authscope/engine/otp";
import { useEffect, useMemo, useState } from "react";
import { encode } from "uqr";
import type { Actor, FlowEvent } from "@/shared/events";
import { Toggle } from "./Toggle";

type Throttle = "account" | "attempt" | "off";
type TotpAttack = "guess" | "replay" | "leak";

interface Enrollment {
  uri: string;
  secret: string;
  account: string;
  issuer: string;
}

const WINDOW_CHOICES: readonly (readonly [number, string])[] = [
  [1, "±1 step: 30 s of clock drift"],
  [0, "The current code only"],
  [10, "±10 steps: 5 minutes either way"],
];

const THROTTLE_CHOICES: readonly (readonly [Throttle, string])[] = [
  ["account", "Limit wrong codes per account"],
  ["attempt", "10 per sign-in attempt (AuthQuake)"],
  ["off", "No limit on wrong codes"],
];

const TOTP_ATTACKS: readonly (readonly [TotpAttack, string])[] = [
  ["guess", "Has the password; guesses the code"],
  ["replay", "Replays the code you just typed"],
  ["leak", "Leaks the secrets table"],
];

const CLOCK_OFFSETS: readonly (readonly [number, string])[] = [
  [0, "right"],
  [-40, "40 s slow"],
  [40, "40 s fast"],
  [-300, "5 min slow"],
];

/** A QR code drawn as one SVG path: one square per dark module. */
export function QrCode({ text, size = 176 }: { text: string; size?: number }) {
  const { n, d } = useMemo(() => {
    const qr = encode(text, { ecc: "M", border: 2 });
    let path = "";
    qr.data.forEach((row, y) => row.forEach((on, x) => (path += on ? `M${x} ${y}h1v1h-1z` : "")));
    return { n: qr.data.length, d: path };
  }, [text]);
  return (
    <svg className="qr" viewBox={`0 0 ${n} ${n}`} width={size} height={size} shapeRendering="crispEdges" role="img" aria-label="QR code holding the otpauth URI">
      <rect width={n} height={n} fill="#fff" />
      <path d={d} fill="#000" />
    </svg>
  );
}

/**
 * A simulated authenticator app: the same RFC 6238 computation a phone runs,
 * in this browser, with a clock that can be set wrong on purpose.
 */
export function Authenticator({ enrollment, onUse }: { enrollment: Enrollment; onUse: (code: string, step: number, offset: number) => void }) {
  const key = useMemo(() => otp.base32Decode(enrollment.secret), [enrollment.secret]);
  const [offset, setOffset] = useState(0);
  const [now, setNow] = useState(() => Date.now());
  const [code, setCode] = useState("······");

  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 250);
    return () => clearInterval(t);
  }, []);

  const phoneTime = now / 1000 + offset;
  const step = otp.timeStep(phoneTime);
  const left = otp.secondsLeft(phoneTime);

  useEffect(() => {
    let live = true;
    void otp.hotp(key, step).then((r) => live && setCode(r.code));
    return () => {
      live = false;
    };
  }, [key, step]);

  return (
    <div className="authenticator" aria-label="Simulated authenticator app">
      <div className="auth-head">
        <span>{enrollment.issuer}</span>
        <span>{enrollment.account}</span>
      </div>
      <div className="auth-code" aria-live="polite">
        {code.slice(0, 3)} {code.slice(3)}
      </div>
      <div className="auth-bar" aria-label={`${left} seconds left`}>
        <span style={{ width: `${(left / 30) * 100}%` }} data-low={left <= 5} />
      </div>
      <div className="auth-row">
        <label>
          Phone clock
          <select value={offset} onChange={(e) => setOffset(Number(e.target.value))}>
            {CLOCK_OFFSETS.map(([v, l]) => (
              <option key={v} value={v}>
                {l}
              </option>
            ))}
          </select>
        </label>
        <button type="button" onClick={() => onUse(code, step, offset)}>
          Type this code
        </button>
      </div>
      <p className="auth-step">
        T = {step} · {left}s left
      </p>
    </div>
  );
}

interface Props {
  runId: string;
  username: string;
  signedInAs?: { subject?: string; method?: string };
  mfaPending: boolean;
  setMfaPending: (v: boolean) => void;
  busy?: string;
  disabled: boolean;
  run: (name: string, fn: () => Promise<string | void>) => Promise<void>;
  api: <T>(path: string, body?: unknown) => Promise<T>;
  local: (from: Actor, to: Actor, label: string, payload?: Record<string, unknown>, status?: FlowEvent["status"]) => void;
}

export function TotpSection({ runId, username, signedInAs, mfaPending, setMfaPending, busy, disabled, run, api, local }: Props) {
  const [settings, setSettings] = useState<{ encrypted: boolean; replayProtection: boolean; window: number; throttle: Throttle }>({
    encrypted: true,
    replayProtection: true,
    window: 1,
    throttle: "account",
  });
  const [enrollment, setEnrollment] = useState<Enrollment>();
  const [pendingConfirm, setPendingConfirm] = useState(false);
  const [recovery, setRecovery] = useState<string[]>();
  const [code, setCode] = useState("");
  const [attack, setAttack] = useState<TotpAttack>("guess");

  // A new run starts from scratch: the factor lived in the old one.
  useEffect(() => {
    setEnrollment(undefined);
    setPendingConfirm(false);
    setRecovery(undefined);
    setCode("");
  }, [runId]);

  const signedInWithPassword = !!signedInAs?.method?.startsWith("password") && signedInAs.subject?.toLowerCase() === username.toLowerCase();

  const enroll = () =>
    run("totp-enroll", async () => {
      const r = await api<Enrollment>("/api/totp/enroll", { runId, ...settings });
      setEnrollment(r);
      setPendingConfirm(true);
      setRecovery(undefined);
      local("browser", "authenticator", "Scans the QR code: the app now holds the secret", { uri: r.uri.replace(/secret=[^&]+/, "secret=…") });
      return "Scan the QR code with an authenticator app (or use the simulated one), then type a code back.";
    });

  const confirm = () =>
    run("totp-confirm", async () => {
      const r = await api<{ recoveryCodes: string[] }>("/api/totp/confirm", { runId, code });
      setPendingConfirm(false);
      setRecovery(r.recoveryCodes);
      setCode("");
      return "Authenticator on. Sign out and in again: after the password, the app asks for a code.";
    });

  const verify = () =>
    run("totp-verify", async () => {
      const r = await api<{ user: string; recoveryCodesLeft?: number }>("/api/totp/verify", { runId, code });
      setMfaPending(false);
      setCode("");
      return r.recoveryCodesLeft !== undefined
        ? `Signed in as ${r.user} with a recovery code; ${r.recoveryCodesLeft} left.`
        : `Signed in as ${r.user} with a password and a code.`;
    });

  const runAttack = () =>
    run("totp-attack", async () => {
      const r = await api<{ takenOver?: boolean; throttled?: boolean; guesses?: number; exposed?: boolean; username?: string; code?: string }>("/api/totp/attack", { runId, username, attack });
      if (attack === "guess") {
        if (r.takenOver) return `The attacker got past the code step after ${r.guesses?.toLocaleString("en-US")} guesses.`;
        return r.throttled ? `Throttling stopped the attacker after ${r.guesses} wrong codes.` : "The attacker didn't get in.";
      }
      if (attack === "replay") return r.takenOver ? "The same code worked twice: account taken over." : "The replayed code was refused.";
      return r.exposed ? `The leaked secret makes ${r.username}'s codes: ${r.code} right now.` : "The leaked table held ciphertext only.";
    });

  const useCode = (c: string, step: number, offset: number) => {
    setCode(c);
    local("authenticator", "browser", `Shows ${c}: HMAC-SHA1(secret, T = ${step}), truncated`, {
      step: `T = floor(phone time / 30) = ${step}`,
      phoneClock: offset === 0 ? "right" : `${Math.abs(offset)} s ${offset < 0 ? "slow" : "fast"}`,
      note: "Computed in this browser from the secret alone: no network, the same as on a phone.",
    });
  };

  return (
    <section className="flow">
      <h2>Authenticator app (TOTP)</h2>
      <p className="hint">
        A second factor for the password account above. Sign in as <strong>{username || "…"}</strong> with its password first, then set it up. Settings are fixed at set-up.
      </p>
      <Toggle label="Encrypt the secret at rest" checked={settings.encrypted} onChange={(on) => setSettings((s) => ({ ...s, encrypted: on }))} />
      <Toggle label="Refuse a code that was already used" checked={settings.replayProtection} onChange={(on) => setSettings((s) => ({ ...s, replayProtection: on }))} />
      <div className="radio" role="radiogroup" aria-label="Codes accepted around now">
        {WINDOW_CHOICES.map(([v, l]) => (
          <label key={v}>
            <input type="radio" name="totp-window" checked={settings.window === v} onChange={() => setSettings((s) => ({ ...s, window: v }))} /> {l}
          </label>
        ))}
      </div>
      <div className="radio" role="radiogroup" aria-label="Wrong-code limit">
        {THROTTLE_CHOICES.map(([v, l]) => (
          <label key={v}>
            <input type="radio" name="totp-throttle" checked={settings.throttle === v} onChange={() => setSettings((s) => ({ ...s, throttle: v }))} /> {l}
          </label>
        ))}
      </div>
      <button onClick={enroll} disabled={disabled || !signedInWithPassword}>
        {busy === "totp-enroll" ? "Working…" : "Set up an authenticator"}
      </button>

      {enrollment && (
        <div className="totp-setup">
          {pendingConfirm && (
            <>
              <QrCode text={enrollment.uri} />
              <p className="hint">
                Scan it with any authenticator app, or type <code>{otp.groupBase32(enrollment.secret)}</code>. Or use the simulated app:
              </p>
            </>
          )}
          <Authenticator enrollment={enrollment} onUse={useCode} />
        </div>
      )}

      <label>
        Code
        <input
          value={code}
          onChange={(e) => setCode(e.target.value)}
          inputMode="numeric"
          autoComplete="one-time-code"
          maxLength={11}
          placeholder="6 digits, or a recovery code"
        />
      </label>
      <div className="button-row">
        <button onClick={confirm} disabled={disabled || !pendingConfirm || !code}>
          {busy === "totp-confirm" ? "Working…" : "Confirm set-up"}
        </button>
        <button onClick={verify} disabled={disabled || !mfaPending || !code}>
          {busy === "totp-verify" ? "Working…" : "Verify code"}
        </button>
      </div>
      {mfaPending && <p className="hint">Password accepted. The code step is open for 5 minutes.</p>}

      {recovery && (
        <details className="recovery" open>
          <summary>Recovery codes, shown once</summary>
          <p className="hint">Each works once in place of a code. Stored as hashes.</p>
          <ul>
            {recovery.map((c) => (
              <li key={c}>
                <code>{c}</code>
              </li>
            ))}
          </ul>
        </details>
      )}

      <div className="radio" role="radiogroup" aria-label="Authenticator attack">
        {TOTP_ATTACKS.map(([v, l]) => (
          <label key={v}>
            <input type="radio" name="totp-attack" checked={attack === v} onChange={() => setAttack(v)} /> {l}
          </label>
        ))}
      </div>
      <button className="attack-button" onClick={runAttack} disabled={disabled}>
        {busy === "totp-attack" ? "Attacking…" : "Run the attack"}
      </button>
    </section>
  );
}
