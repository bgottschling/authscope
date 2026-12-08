"use client";

import { useCallback, useEffect, useState } from "react";
import type { Actor, FlowEvent } from "@/shared/events";
import { Toggle } from "./Toggle";

type EmailAttack = "guess-code" | "scanner" | "own-link" | "reset-host" | "reset-replay" | "reset-enumerate";

const EMAIL_ATTACKS: readonly (readonly [EmailAttack, string])[] = [
  ["guess-code", "Guess an emailed code"],
  ["scanner", "A mail scanner opens the newest link"],
  ["own-link", "Send you the attacker's own link (login CSRF)"],
  ["reset-host", "Poison the reset link's Host header"],
  ["reset-replay", "Reuse the newest reset link"],
  ["reset-enumerate", "Find accounts through the reset form"],
];

interface Message {
  id: string;
  to: string[];
  subject: string;
  at: string;
  text: string;
}

interface Settings {
  leaky: boolean;
  limited: boolean;
  bind: boolean;
  oneClick: boolean;
  singleUse: boolean;
  signOutEverywhere: boolean;
  linkFromHost: boolean;
}

interface Props {
  runId: string;
  username: string;
  busy?: string;
  disabled: boolean;
  run: (name: string, fn: () => Promise<string | void>) => Promise<void>;
  api: <T>(path: string, body?: unknown) => Promise<T>;
  local: (from: Actor, to: Actor, label: string, payload?: Record<string, unknown>, status?: FlowEvent["status"]) => void;
}

const URL_RE = /(https?:\/\/[^\s]+)/g;

/** Message text with its links clickable: opened in a new tab, with no Referer. */
function Linkified({ text }: { text: string }) {
  return (
    <pre className="mail-text">
      {text.split(URL_RE).map((part, i) =>
        i % 2 === 1 ? (
          <a key={i} href={part} target="_blank" rel="noreferrer">
            {part}
          </a>
        ) : (
          part
        ),
      )}
    </pre>
  );
}

export function EmailSection({ runId, username, busy, disabled, run, api, local }: Props) {
  const [s, setS] = useState<Settings>({ leaky: false, limited: true, bind: true, oneClick: false, singleUse: true, signOutEverywhere: true, linkFromHost: false });
  const [code, setCode] = useState("");
  const [attack, setAttack] = useState<EmailAttack>("guess-code");
  const [domain, setDomain] = useState<string>();
  const [messages, setMessages] = useState<Message[]>([]);
  const [open, setOpen] = useState<string>();
  const [inboxError, setInboxError] = useState<string>();
  const [bait, setBait] = useState<string>();
  const set = (patch: Partial<Settings>) => setS((p) => ({ ...p, ...patch }));
  const address = domain ? `${username.toLowerCase()}@${domain}` : username;

  const refresh = useCallback(async () => {
    if (!runId) return;
    const r = await fetch(`/api/inbox?run=${encodeURIComponent(runId)}`, { cache: "no-store" });
    const body = (await r.json().catch(() => ({}))) as { domain?: string; messages?: Message[]; error?: string };
    if (body.domain) setDomain(body.domain);
    setMessages(body.messages ?? []);
    setInboxError(r.ok ? undefined : body.error);
  }, [runId]);

  useEffect(() => {
    setMessages([]);
    setBait(undefined);
    void refresh();
    const t = setInterval(() => void refresh(), 4000);
    return () => clearInterval(t);
  }, [refresh]);

  const act = (name: string, fn: () => Promise<string | void>) =>
    run(name, async () => {
      try {
        return await fn();
      } finally {
        setTimeout(() => void refresh(), 400);
      }
    });

  const sendCode = () =>
    act("email-code", async () => {
      await api("/api/email/code", { runId, email: address, leaky: s.leaky, limited: s.limited });
      return s.leaky ? `Code sent to ${address}.` : "If that account exists, a code is on its way. Check the inbox below.";
    });

  const verifyCode = () =>
    act("email-verify", async () => {
      const r = await api<{ user: string }>("/api/email/code/verify", { runId, email: address, code });
      setCode("");
      return `Signed in as ${r.user} with an emailed code.`;
    });

  const sendLink = () =>
    act("email-link", async () => {
      await api("/api/email/link", { runId, email: address, leaky: s.leaky, bind: s.bind, oneClick: s.oneClick });
      return "If that account exists, a link is on its way. Open it from the inbox below.";
    });

  const sendReset = () =>
    act("email-reset", async () => {
      await api("/api/password/reset", { runId, email: address, leaky: s.leaky, linkFromHost: s.linkFromHost, singleUse: s.singleUse, signOutEverywhere: s.signOutEverywhere });
      return "If that account exists, a reset link is on its way. Open it from the inbox below.";
    });

  const runAttack = () =>
    act("email-attack", async () => {
      setBait(undefined);
      const r = await api<{ takenOver?: boolean; guesses?: number; burned?: boolean; link?: string; found?: string[]; reason?: string; limited?: boolean }>("/api/email/attack", {
        runId,
        username,
        attack,
        ...s,
      });
      switch (attack) {
        case "guess-code":
          return r.takenOver ? `The attacker guessed the code (${r.guesses?.toLocaleString("en-US")} guesses).` : `The limits stopped the attacker after ${r.guesses} guesses.`;
        case "scanner":
          return r.burned ? "The scanner's GET used the link up: your click will fail." : "The scanner saw a page with a button; your link still works.";
        case "own-link":
          setBait(r.link);
          return "The attacker sent you a link. Open it below to see what happens.";
        case "reset-host":
          return r.takenOver ? `The attacker reset ${username}'s password through the poisoned link.` : "The reset link pointed at the real site; the attacker got nothing.";
        case "reset-replay":
          return r.takenOver ? `The old reset link worked: the attacker set ${username}'s password.` : `Refused: ${r.reason}`;
        case "reset-enumerate":
          return r.found?.length ? `The attacker now knows ${r.found.length} real accounts.` : "The reset form gave nothing away.";
      }
    });

  const useCodeFrom = (m: Message) => {
    const c = m.text.match(/\b(\d{6})\b/)?.[1];
    if (!c) return;
    setCode(c);
    local("mail", "browser", `Reads the code in the inbox: ${c}`, { subject: m.subject, to: m.to.join(", ") });
  };

  return (
    <section className="flow">
      <h2>Email: codes, magic links and reset</h2>
      <p className="hint">
        For the password account above. Mail goes to the lab&apos;s own catcher; {username || "its"} address is <code>{address}</code>.
      </p>
      <Toggle label="Leaky answers: say when there's no account" checked={s.leaky} onChange={(on) => set({ leaky: on })} />

      <h3>Sign-in code</h3>
      <Toggle label="Limit tries: 5 per code, 5 codes an hour" checked={s.limited} onChange={(on) => set({ limited: on })} />
      <button onClick={sendCode} disabled={disabled || !username}>
        {busy === "email-code" ? "Sending…" : "Email me a code"}
      </button>
      <label>
        Code from the email
        <input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" maxLength={6} placeholder="6 digits" />
      </label>
      <button onClick={verifyCode} disabled={disabled || code.length !== 6}>
        {busy === "email-verify" ? "Working…" : "Sign in with the code"}
      </button>

      <h3>Magic link</h3>
      <Toggle label="Only the browser that asked can use it" checked={s.bind} onChange={(on) => set({ bind: on })} />
      <Toggle label="One click: opening the link signs in" checked={s.oneClick} onChange={(on) => set({ oneClick: on })} />
      <button onClick={sendLink} disabled={disabled || !username}>
        {busy === "email-link" ? "Sending…" : "Email me a sign-in link"}
      </button>

      <h3>Password reset</h3>
      <Toggle label="Links work once, for 30 minutes" checked={s.singleUse} onChange={(on) => set({ singleUse: on })} />
      <Toggle label="Sign out everywhere after a reset" checked={s.signOutEverywhere} onChange={(on) => set({ signOutEverywhere: on })} />
      <Toggle label="Build the link from the request's Host header" checked={s.linkFromHost} onChange={(on) => set({ linkFromHost: on })} />
      <button onClick={sendReset} disabled={disabled || !username}>
        {busy === "email-reset" ? "Sending…" : "Email me a reset link"}
      </button>

      <div className="radio" role="radiogroup" aria-label="Email attack">
        {EMAIL_ATTACKS.map(([v, l]) => (
          <label key={v}>
            <input type="radio" name="email-attack" checked={attack === v} onChange={() => setAttack(v)} /> {l}
          </label>
        ))}
      </div>
      <button className="attack-button" onClick={runAttack} disabled={disabled}>
        {busy === "email-attack" ? "Attacking…" : "Run the attack"}
      </button>
      {bait && (
        <p className="bait">
          From the attacker: &ldquo;Your document is ready.&rdquo;{" "}
          <a href={bait} target="_blank" rel="noreferrer">
            Open it
          </a>
        </p>
      )}
      <p className="hint">Settings apply to each email when it&apos;s sent. Reset attacks change the account&apos;s password: set a new one from the inbox afterwards.</p>

      <div className="inbox" aria-label="This run's inbox">
        <div className="inbox-head">
          <h3>Inbox</h3>
          <button className="link" onClick={() => void refresh()}>
            Refresh
          </button>
        </div>
        {inboxError && <p className="note error">{inboxError}</p>}
        {messages.length === 0 && !inboxError && <p className="hint">Nothing yet. Mail to {domain ? `@${domain}` : "this run"} shows up here.</p>}
        <ul>
          {messages.map((m) => (
            <li key={m.id} data-open={open === m.id}>
              <button className="mail-row" onClick={() => setOpen(open === m.id ? undefined : m.id)}>
                <span className="mail-subject">{m.subject}</span>
                <span className="mail-meta">
                  {m.to[0]?.split("@")[0]} · {new Date(m.at).toLocaleTimeString()}
                </span>
              </button>
              {open === m.id && (
                <div className="mail-body">
                  <Linkified text={m.text} />
                  {/\b\d{6}\b/.test(m.text) && (
                    <button className="link" onClick={() => useCodeFrom(m)}>
                      Use this code
                    </button>
                  )}
                </div>
              )}
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}
