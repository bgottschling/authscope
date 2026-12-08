// The SMS lab: texted codes as a second factor, over a simulated phone
// network. Nothing is really sent: the lab plays the messaging gateway, the
// carrier and the phone, and every number is in 555-0100 to 555-0199, a range
// reserved for fiction. Attacks: a SIM swap (the number moves to the
// attacker's SIM, and the codes follow it), an authenticator app undone by
// a "text me instead" fallback, and texts requested in a loop.

import { createHash, randomInt } from "node:crypto";
import * as sms from "@authscope/engine/sms";
import type { Actor } from "@/shared/events";
import { config } from "./config";
import { emit } from "./events";
import { FlowError } from "./passkey";
import { mac } from "./secretbox";
import { describeSession } from "./session";
import {
  accountKey,
  activeEmailCode,
  addSmsMessage,
  cancelEmailTokens,
  confirmSmsFactor,
  deleteMfaTicket,
  emailToken,
  emailTokensSince,
  hashToken,
  mfaTicket,
  passwordAccount,
  recordCodeAttempt,
  saveEmailToken,
  saveSmsFactor,
  setSimHolder,
  smsFactor,
  smsMessages,
  spendEmailToken,
  totpFactor,
  type Session,
  type SmsFactor,
} from "./store";
import { markFailed, recordSignIn, step } from "./telemetry";
import { newTicket, signedInAccount } from "./totp";

export interface SmsSettings {
  /** Ask the carrier about a recent SIM change before texting a code. */
  simCheck: boolean;
  /** 3 texts per 10 minutes per number. */
  limited: boolean;
}

type StartSession = (s: Omit<Session, "idHash" | "createdAt" | "expiresAt">) => Promise<Session>;

const CODE_MINUTES = 5;
const TRIES_PER_CODE = 5;
const FLOOD_TRIES = 10;
const NOTE_FICTION = "made up: 555-0100 to 555-0199 are reserved for fiction, and the lab sends nothing";

/** The account's number: +1 202-555-01NN, picked from the run and the name. */
export function phoneFor(runId: string, username: string): string {
  const n = createHash("sha256").update(`${runId}/${username.toLowerCase()}`).digest()[0]! % 100;
  return `+1 202-555-01${String(n).padStart(2, "0")}`;
}

// The origin-bound line names the host alone, no port.
const host = () => new URL(config.publicUrl).hostname;
const codeHash = (runId: string, username: string, code: string) => mac(`${accountKey(runId, username)}/sms/${code}`);
const minutesSince = (t?: number) => (t === undefined ? undefined : (Date.now() - t) / 60_000);
const ending = (phone: string) => phone.slice(-2);

function settingsPayload(s: SmsSettings) {
  return { simSwapCheck: s.simCheck ? "on" : "off", textLimit: s.limited ? `${sms.TEXT_LIMIT.texts} per ${sms.TEXT_LIMIT.minutes} minutes` : "none" };
}

// ---------- The simulated network ----------

/** The gateway takes the text; the network delivers it to whoever holds the number's SIM. */
async function deliver(runId: string, f: SmsFactor, body: string, s: SmsSettings, quiet = false): Promise<void> {
  await addSmsMessage({ runId, username: f.username, phone: f.phone, deliveredTo: f.simHolder, body });
  if (quiet) return;
  emit({
    runId,
    from: "app",
    to: "carrier",
    kind: "request",
    label: `POST /messages: a text to ${f.phone} (the gateway, simulated)`,
    status: !s.simCheck && f.simHolder === "attacker" ? "fail" : "pass",
    checks: [sms.checkSimSwap(s.simCheck, minutesSince(f.simChangedAt)), sms.checkTextLimits(s.limited)],
    payload: {
      to: `${f.phone} (${NOTE_FICTION})`,
      body,
      lastLine: "\"@host #code\" binds the code to this site for browsers that autofill it (WebOTP); a person can still type it anywhere",
      costToTheApp: `about $${sms.COST_PER_TEXT_USD.toFixed(2)}`,
    },
  });
  if (f.simHolder === "user") {
    emit({ runId, from: "carrier", to: "browser", kind: "response", label: "The phone shows the text", status: "pass", payload: { body } });
  } else {
    emit({
      runId,
      from: "carrier",
      to: "attacker",
      kind: "attack",
      label: "Delivered to the attacker's SIM: the number moved",
      status: "fail",
      payload: { body, why: "the network routes by number, and the number now belongs to the attacker's SIM" },
    });
  }
}

/** With the check on, the app asks the carrier whether the SIM changed lately, and won't text if it did. */
async function simGate(runId: string, f: SmsFactor, s: SmsSettings, actor: Actor): Promise<void> {
  if (!s.simCheck) return;
  const minutes = minutesSince(f.simChangedAt);
  const recent = minutes !== undefined && minutes < sms.SIM_CHANGE_DAYS * 24 * 60;
  emit({
    runId,
    from: "app",
    to: "carrier",
    kind: "request",
    label: `Asks the carrier: has ${f.phone}'s SIM changed in ${sms.SIM_CHANGE_DAYS} days?`,
    payload: { api: "a SIM-swap check, as carriers offer through network APIs (CAMARA SIM Swap, for one)" },
  });
  emit({ runId, from: "carrier", to: "app", kind: "response", label: recent ? `Yes, ${Math.round(minutes!)} minutes ago` : "No", status: recent ? "warn" : "pass" });
  if (!recent) return;
  emit({
    runId,
    from: "app",
    to: actor,
    kind: "response",
    label: "403: no code by text, the SIM changed recently",
    status: "pass",
    checks: [sms.checkSimSwap(true, minutes)],
    payload: { instead: "another factor (an authenticator app, a passkey), and an email to the owner: \"your number moved to a new SIM\"" },
  });
  throw new FlowError(403, `This number's SIM changed recently, so the lab won't text a code to it. Use another factor, or wait ${sms.SIM_CHANGE_DAYS} days.`);
}

/** Texts a fresh code to the account's number, under the SIM check and the send limit. */
async function sendCode(runId: string, username: string, s: SmsSettings, actor: Actor, opts: { quiet?: boolean } = {}): Promise<SmsFactor> {
  const f = await smsFactor(runId, username);
  if (!f) throw new FlowError(409, "This account has no phone. Add one first.");
  await simGate(runId, f, s, actor);
  if (s.limited && (await emailTokensSince(runId, username, "sms", Date.now() - sms.TEXT_LIMIT.minutes * 60_000)) >= sms.TEXT_LIMIT.texts) {
    if (!opts.quiet) {
      emit({ runId, from: "app", to: actor, kind: "response", label: `429: ${sms.TEXT_LIMIT.texts} texts in ${sms.TEXT_LIMIT.minutes} minutes already`, status: "pass", checks: [sms.checkTextLimits(true)] });
    }
    throw new FlowError(429, `This number got ${sms.TEXT_LIMIT.texts} texts in the last ${sms.TEXT_LIMIT.minutes} minutes. Try again later.`, { "Retry-After": String(sms.TEXT_LIMIT.minutes * 60) });
  }
  const code = String(randomInt(0, 1_000_000)).padStart(6, "0");
  const tokenHash = codeHash(runId, username, code);
  await saveEmailToken({
    tokenHash,
    runId,
    username,
    purpose: "sms",
    oneClick: false,
    singleUse: true,
    maxAttempts: TRIES_PER_CODE,
    signOutAll: true,
    expiresAt: Date.now() + CODE_MINUTES * 60_000,
  });
  if (!opts.quiet) {
    emit({
      runId,
      from: "app",
      to: "database",
      kind: "request",
      label: "INSERT INTO email_tokens (a texted code)",
      status: "pass",
      payload: { stored: tokenHash, why: "HMAC under a key outside the database, like emailed codes", expires: `${CODE_MINUTES} minutes`, wrongTries: TRIES_PER_CODE },
    });
  }
  await deliver(runId, f, sms.smsBody(code, host()), s, opts.quiet);
  return f;
}

type CodeTry = { result: "ok" } | { result: "wrong"; tries: number; spent: boolean } | { result: "none" };

async function tryCode(runId: string, username: string, code: string): Promise<CodeTry> {
  const active = await activeEmailCode(runId, username, "sms");
  if (!active) return { result: "none" };
  const t = /^\d{6}$/.test(code) ? await emailToken(codeHash(runId, username, code)) : undefined;
  if (t && t.purpose === "sms" && (await spendEmailToken(t.tokenHash))) {
    await cancelEmailTokens(runId, username, "sms");
    return { result: "ok" };
  }
  const tries = await recordCodeAttempt(active.tokenHash);
  return { result: "wrong", tries, spent: tries >= TRIES_PER_CODE };
}

// ---------- Adding a phone ----------

export function addPhone(runId: string, session: Session | undefined, s: SmsSettings) {
  return step("sms.enroll", { "authscope.run": runId }, async () => {
    const account = await signedInAccount(runId, session);
    const phone = phoneFor(runId, account.username);
    emit({
      runId,
      from: "browser",
      to: "app",
      kind: "request",
      label: "POST /api/sms/enroll",
      payload: { phone: `${phone} (${NOTE_FICTION})`, serverSettings: settingsPayload(s), session: "signed in with the password: only the owner adds a phone" },
    });
    await saveSmsFactor(runId, account.username, phone);
    emit({
      runId,
      from: "app",
      to: "database",
      kind: "request",
      label: "INSERT INTO sms_factors (not confirmed yet)",
      status: "pass",
      checks: [sms.RESTRICTED],
      payload: { phone, confirmed: "not yet: a code typed back proves the number reaches this person" },
    });
    await sendCode(runId, account.username, s, "browser");
    emit({ runId, from: "app", to: "browser", kind: "response", label: `200: a code is on its way to the number ending ${ending(phone)}`, status: "pass" });
    return { phone };
  });
}

export function confirmPhone(runId: string, session: Session | undefined, code: unknown) {
  return step("sms.confirm", { "authscope.run": runId }, async () => {
    const account = await signedInAccount(runId, session);
    const f = await smsFactor(runId, account.username);
    if (!f) throw new FlowError(409, "Add a phone first.");
    if (f.confirmedAt) throw new FlowError(409, "This phone is already confirmed. Add it again to start over.");
    const typed = String(code ?? "").replace(/\s/g, "");
    emit({ runId, from: "browser", to: "app", kind: "request", label: "POST /api/sms/confirm", payload: { code: typed } });
    const r = await tryCode(runId, account.username, typed);
    if (r.result !== "ok") {
      emit({ runId, from: "app", to: "browser", kind: "response", label: "400: that code doesn't match", status: "fail" });
      throw new FlowError(400, r.result === "none" ? "No code is waiting: add the phone again." : "That code doesn't match the text.");
    }
    await confirmSmsFactor(runId, account.username);
    const hasTotp = Boolean((await totpFactor(runId, account.username))?.confirmedAt);
    emit({
      runId,
      from: "app",
      to: "browser",
      kind: "response",
      label: "200: phone confirmed; sign-in can text a code now",
      status: hasTotp ? "warn" : "pass",
      checks: [sms.RESTRICTED, sms.checkWeakestFallback(hasTotp)],
      payload: { next: "Sign out and in again: after the password, ask for a text." },
    });
    return { phone: f.phone };
  });
}

// ---------- Sign-in: the code step ----------

export function textSignInCode(runId: string, ticket: string | undefined, s: SmsSettings) {
  return step("sms.send", { "authscope.run": runId }, async () => {
    emit({ runId, from: "browser", to: "app", kind: "request", label: "POST /api/sms/send (\"text me a code\")", payload: { serverSettings: settingsPayload(s) } });
    const t = ticket ? await mfaTicket(hashToken(ticket)) : undefined;
    if (!t || t.runId !== runId) {
      emit({ runId, from: "app", to: "browser", kind: "response", label: "401: no code step in progress", status: "fail" });
      throw new FlowError(401, "Sign in with your password first: the code step expired or was used up.");
    }
    if (!(await smsFactor(runId, t.username))?.confirmedAt) throw new FlowError(409, "This account has no confirmed phone.");
    const f = await sendCode(runId, t.username, s, "browser");
    emit({ runId, from: "app", to: "browser", kind: "response", label: `202: code texted to the number ending ${ending(f.phone)}`, status: "pass" });
    return { ending: ending(f.phone) };
  });
}

export function verifyTextedCode(runId: string, ticket: string | undefined, code: unknown, startSession: StartSession) {
  return step("sms.verify", { "authscope.run": runId, "authscope.attack": "none" }, async () => {
    const typed = String(code ?? "").replace(/\s/g, "");
    emit({ runId, from: "browser", to: "app", kind: "request", label: "POST /api/sms/verify", payload: { code: typed } });
    const t = ticket ? await mfaTicket(hashToken(ticket)) : undefined;
    if (!t || t.runId !== runId) {
      emit({ runId, from: "app", to: "browser", kind: "response", label: "401: no code step in progress", status: "fail" });
      throw new FlowError(401, "Sign in with your password first: the code step expired or was used up.");
    }
    const r = await tryCode(runId, t.username, typed);
    if (r.result !== "ok") {
      markFailed("wrong code");
      recordSignIn("sms", "rejected");
      const message = r.result === "none" ? "No code is waiting: ask for a text first." : r.spent ? "Wrong code. That was the last try for this one: ask for a new text." : "Wrong code.";
      emit({ runId, from: "app", to: "browser", kind: "response", label: `401: ${message.replace(/\.$/, "").toLowerCase()}`, status: "fail", payload: r.result === "wrong" ? { serverSideOnly: { wrongTries: `${r.tries} of ${TRIES_PER_CODE}` } } : undefined });
      throw new FlowError(401, message);
    }
    await deleteMfaTicket(hashToken(ticket!));
    const session = await startSession({ method: "password+sms", subject: t.username, verifiedPerson: false, account: accountKey(runId, t.username) });
    recordSignIn("sms", "success");
    emit({
      runId,
      from: "app",
      to: "browser",
      kind: "response",
      label: `Signed in as ${t.username} with a password and a texted code (Set-Cookie: session)`,
      status: "pass",
      checks: [{ id: "phishing", label: "Phishing-resistant", status: "info", detail: "no: a look-alike page can ask for the texted code and relay it" }, sms.RESTRICTED],
      payload: describeSession(session),
    });
    return { user: t.username };
  });
}

// ---------- The simulated phone ----------

export async function phoneView(runId: string, username: string) {
  const f = await smsFactor(runId, username);
  if (!f) return { phone: undefined, confirmed: false, service: "none" as const, messages: [] };
  return {
    phone: f.phone,
    confirmed: Boolean(f.confirmedAt),
    service: f.simHolder === "user" ? ("ok" as const) : ("lost" as const),
    // The owner's phone keeps what it got before; while the SIM is gone, nothing new arrives.
    messages: await smsMessages(runId, username, "user"),
  };
}

/** The owner proves who they are at a store and gets the number back on their own SIM. */
export function restoreSim(runId: string, username: unknown) {
  return step("sms.restore", { "authscope.run": runId }, async () => {
    if (typeof username !== "string") throw new FlowError(400, "Name the account.");
    const f = await smsFactor(runId, username);
    if (!f) throw new FlowError(404, "That account has no phone.");
    // The lab forgets this change, so the SIM check doesn't block the owner's own codes for a week.
    await setSimHolder(runId, username, "user", null);
    emit({
      runId,
      from: "carrier",
      to: "browser",
      kind: "response",
      label: `${f.phone} is back on the owner's SIM`,
      status: "pass",
      payload: { how: "the owner went to a store with ID", note: "a real carrier would report this change too; the lab forgets it so you can try again" },
    });
    return { phone: f.phone };
  });
}

// ---------- Attacks ----------

async function target(runId: string, username: unknown): Promise<SmsFactor> {
  if (typeof username !== "string" || !/^[A-Za-z0-9._-]{1,32}$/.test(username)) throw new FlowError(400, "Name the account to attack.");
  if (!(await passwordAccount(runId, username))) throw new FlowError(404, "No account by that name in this run: create one first.");
  const f = await smsFactor(runId, username);
  if (!f?.confirmedAt) throw new FlowError(409, `${username} has no confirmed phone. Add one and type the code back first.`);
  return f;
}

/** The attacker talks the carrier into moving the number, then signs in with the password and a texted code. */
export function simSwap(runId: string, username: unknown, s: SmsSettings) {
  return step("sms.attack.sim-swap", { "authscope.run": runId, "authscope.attack": "sim-swap" }, async () => {
    const f = await target(runId, username);
    const hasTotp = Boolean((await totpFactor(runId, f.username))?.confirmedAt);
    emit({
      runId,
      from: "attacker",
      to: "carrier",
      kind: "attack",
      label: `Calls the carrier as ${f.username}: "I lost my phone, move my number to this new SIM"`,
      status: "warn",
      payload: {
        theyKnow: "name, address, date of birth, the last digits of a card: details from old breaches",
        otherRoutes: "a bribed store employee, or porting the number out to another carrier",
      },
    });
    await setSimHolder(runId, f.username, "attacker", new Date());
    emit({ runId, from: "carrier", to: "attacker", kind: "attack", label: `${f.phone} now belongs to the attacker's SIM`, status: "fail" });
    emit({ runId, from: "carrier", to: "browser", kind: "attack", label: `${f.username}'s phone: no service`, status: "warn", payload: { theOwnerSees: "\"SOS only\": often the first and only sign" } });

    const ticket = await newTicket(runId, f.username);
    emit({
      runId,
      from: "attacker",
      to: "app",
      kind: "attack",
      label: `Signs in with ${f.username}'s password; the code step opens`,
      status: "warn",
      payload: { thePassword: "from a breach or a phishing page: the case a second factor is for" },
    });
    if (hasTotp) {
      emit({
        runId,
        from: "attacker",
        to: "app",
        kind: "attack",
        label: "Skips the authenticator app: \"text me a code instead\"",
        status: "fail",
        checks: [sms.checkWeakestFallback(true)],
      });
    }
    try {
      await sendCode(runId, f.username, s, "attacker");
    } catch (e) {
      if (e instanceof FlowError && (e.status === 403 || e.status === 429)) {
        await deleteMfaTicket(hashToken(ticket));
        recordSignIn("sms", "failure", undefined, "sim-swap");
        return { takenOver: false, blocked: e.status === 403, limited: e.status === 429 };
      }
      throw e;
    }
    const [text] = await smsMessages(runId, f.username, "attacker", 1);
    const code = text ? sms.originBoundCode(text.body)?.code : undefined;
    const r = code ? await tryCode(runId, f.username, code) : ({ result: "none" } as const);
    if (r.result !== "ok") throw new FlowError(500, "The texted code didn't reach the attacker's SIM.");
    await deleteMfaTicket(hashToken(ticket));
    recordSignIn("sms", "success", undefined, "sim-swap");
    emit({
      runId,
      from: "app",
      to: "attacker",
      kind: "response",
      label: `Signed in as ${f.username}: the texted code worked`,
      status: "fail",
      checks: [sms.checkSimSwap(false, 0), ...(hasTotp ? [sms.checkWeakestFallback(true)] : [])],
      payload: {
        lesson: "The phone network can't prove who holds a number. Ask the carrier about SIM changes before texting a code, and offer (better, require) an authenticator app or a passkey.",
        restore: "Get the number back from the SMS panel.",
      },
    });
    return { takenOver: true, code };
  });
}

/** The attacker, password in hand, asks for a text again and again: a bill for the app, a flood for the owner. */
export function floodTexts(runId: string, username: unknown, s: SmsSettings) {
  return step("sms.attack.flood", { "authscope.run": runId, "authscope.attack": "sms-flood" }, async () => {
    const f = await target(runId, username);
    emit({
      runId,
      from: "attacker",
      to: "app",
      kind: "attack",
      label: `Asks for a code by text, ${FLOOD_TRIES} times in a row`,
      status: "warn",
      payload: {
        why: "each text costs the app money (SMS pumping, when the numbers are premium lines the attacker earns from), and a flood buries the owner's phone",
        needs: "here, the password; an endpoint that texts before any password (sign-up, \"sign in with a text\") needs nothing",
      },
    });
    let sent = 0;
    let stoppedBy: string | undefined;
    for (let k = 0; k < FLOOD_TRIES; k++) {
      try {
        await sendCode(runId, f.username, s, "attacker", { quiet: k > 0 });
        sent++;
      } catch (e) {
        if (!(e instanceof FlowError) || (e.status !== 429 && e.status !== 403)) throw e;
        stoppedBy = e.status === 429 ? "the send limit" : "the SIM check";
        break;
      }
    }
    if (stoppedBy) {
      emit({
        runId,
        from: "app",
        to: "attacker",
        kind: "response",
        label: `Stopped after ${sent} ${sent === 1 ? "text" : "texts"} by ${stoppedBy}`,
        status: "pass",
        checks: [sms.checkTextLimits(s.limited)],
        payload: { cost: `about $${(sent * sms.COST_PER_TEXT_USD).toFixed(2)}` },
      });
      return { sent, stopped: true };
    }
    emit({
      runId,
      from: "app",
      to: "attacker",
      kind: "response",
      label: `${sent} texts sent, and nothing stopped them`,
      status: "fail",
      checks: [sms.checkTextLimits(false)],
      payload: {
        cost: `about $${(sent * sms.COST_PER_TEXT_USD).toFixed(2)} now; a botnet making 100,000 requests runs up ${sms.textingCost(100_000)}`,
        theOwner: `${sent} texts on their phone, each with a code they didn't ask for`,
        fixes: "limits per number and per account, a CAPTCHA before texting, and allow-lists of countries the app serves",
      },
    });
    return { sent, stopped: false };
  });
}
